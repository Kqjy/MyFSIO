use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use super::eval::Record;
use super::value::Value;

pub trait RecordSource {
    fn next_record(&mut self) -> Result<Option<Record>, String>;
}

const CSV_MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const JSON_MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;
const JSON_MAX_DOCUMENT_BYTES: u64 = 128 * 1024 * 1024;
const PARQUET_MAX_ROW_GROUP_BYTES: i64 = 256 * 1024 * 1024;

struct BudgetReader<R> {
    inner: R,
    used: Arc<AtomicU64>,
    limit: u64,
    label: &'static str,
}

impl<R> BudgetReader<R> {
    fn new(inner: R, limit: u64, label: &'static str) -> (BudgetReader<R>, Arc<AtomicU64>) {
        let used = Arc::new(AtomicU64::new(0));
        (
            BudgetReader {
                inner,
                used: used.clone(),
                limit,
                label,
            },
            used,
        )
    }
}

impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.used.load(Ordering::Relaxed) >= self.limit {
            return Err(std::io::Error::other(format!(
                "A single {} exceeds the maximum supported size of {} bytes",
                self.label, self.limit
            )));
        }
        let n = self.inner.read(buf)?;
        self.used.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

pub struct CountingReader<R> {
    inner: R,
    count: Arc<AtomicU64>,
}

impl<R> CountingReader<R> {
    pub fn new(inner: R) -> (CountingReader<R>, Arc<AtomicU64>) {
        let count = Arc::new(AtomicU64::new(0));
        (
            CountingReader {
                inner,
                count: count.clone(),
            },
            count,
        )
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

pub struct CsvHeaderMode {
    pub use_names: bool,
    pub skip_first: bool,
}

impl CsvHeaderMode {
    pub fn from_file_header_info(info: &str) -> CsvHeaderMode {
        match info {
            "USE" => CsvHeaderMode {
                use_names: true,
                skip_first: true,
            },
            "IGNORE" => CsvHeaderMode {
                use_names: false,
                skip_first: true,
            },
            _ => CsvHeaderMode {
                use_names: false,
                skip_first: false,
            },
        }
    }
}

pub struct CsvSource {
    reader: csv::Reader<Box<dyn Read + Send>>,
    columns: Arc<Vec<String>>,
    record: csv::StringRecord,
    budget: Arc<AtomicU64>,
}

impl CsvSource {
    pub fn new(
        input: Box<dyn Read + Send>,
        delimiter: u8,
        quote: u8,
        comment: Option<u8>,
        header: CsvHeaderMode,
    ) -> Result<CsvSource, String> {
        let (bounded, budget) = BudgetReader::new(input, CSV_MAX_RECORD_BYTES, "CSV record");
        let bounded: Box<dyn Read + Send> = Box::new(bounded);
        let mut reader = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .quote(quote)
            .comment(comment)
            .has_headers(header.skip_first)
            .flexible(true)
            .from_reader(bounded);
        let columns = if header.use_names {
            let headers = reader
                .headers()
                .map_err(|e| format!("Failed reading CSV header: {}", e))?;
            headers.iter().map(|h| h.to_string()).collect()
        } else {
            Vec::new()
        };
        budget.store(0, Ordering::Relaxed);
        Ok(CsvSource {
            reader,
            columns: Arc::new(columns),
            record: csv::StringRecord::new(),
            budget,
        })
    }

    fn ensure_columns(&mut self, width: usize) {
        if self.columns.len() < width {
            let mut names = (*self.columns).clone();
            for i in names.len()..width {
                names.push(format!("_{}", i + 1));
            }
            self.columns = Arc::new(names);
        }
    }
}

impl RecordSource for CsvSource {
    fn next_record(&mut self) -> Result<Option<Record>, String> {
        let more = self
            .reader
            .read_record(&mut self.record)
            .map_err(|e| format!("Malformed CSV input: {}", e))?;
        self.budget.store(0, Ordering::Relaxed);
        if !more {
            return Ok(None);
        }
        self.ensure_columns(self.record.len());
        let values: Vec<Value> = self.record.iter().map(Value::infer_from_text).collect();
        Ok(Some(Record::Tabular {
            columns: self.columns.clone(),
            values,
        }))
    }
}

pub struct JsonSource {
    iter: serde_json::StreamDeserializer<
        'static,
        serde_json::de::IoRead<Box<dyn Read + Send>>,
        serde_json::Value,
    >,
    pending: std::collections::VecDeque<serde_json::Value>,
    flatten_arrays: bool,
    budget: Arc<AtomicU64>,
}

impl JsonSource {
    pub fn new(input: Box<dyn Read + Send>, document_mode: bool) -> JsonSource {
        let (limit, label) = if document_mode {
            (JSON_MAX_DOCUMENT_BYTES, "JSON document")
        } else {
            (JSON_MAX_RECORD_BYTES, "JSON record")
        };
        let (bounded, budget) = BudgetReader::new(input, limit, label);
        let bounded: Box<dyn Read + Send> = Box::new(bounded);
        JsonSource {
            iter: serde_json::Deserializer::from_reader(bounded).into_iter(),
            pending: std::collections::VecDeque::new(),
            flatten_arrays: document_mode,
            budget,
        }
    }

    fn to_record(value: serde_json::Value) -> Record {
        match Value::from_json(value) {
            obj @ Value::Object(_) => Record::Document(obj),
            other => Record::Document(Value::Object(vec![("_1".to_string(), other)])),
        }
    }
}

impl RecordSource for JsonSource {
    fn next_record(&mut self) -> Result<Option<Record>, String> {
        loop {
            if let Some(value) = self.pending.pop_front() {
                return Ok(Some(Self::to_record(value)));
            }
            let next = self.iter.next();
            self.budget.store(0, Ordering::Relaxed);
            match next {
                None => return Ok(None),
                Some(Err(e)) => return Err(format!("Malformed JSON input: {}", e)),
                Some(Ok(serde_json::Value::Array(items))) if self.flatten_arrays => {
                    self.pending.extend(items);
                }
                Some(Ok(value)) => return Ok(Some(Self::to_record(value))),
            }
        }
    }
}

pub struct ParquetSource {
    iter: parquet::record::reader::RowIter<'static>,
}

impl ParquetSource {
    pub fn new(file: std::fs::File) -> Result<ParquetSource, String> {
        Self::with_row_group_limit(file, PARQUET_MAX_ROW_GROUP_BYTES)
    }

    pub(crate) fn with_row_group_limit(
        file: std::fs::File,
        limit: i64,
    ) -> Result<ParquetSource, String> {
        use parquet::file::properties::ReaderProperties;
        use parquet::file::reader::{FileReader, SerializedFileReader};
        use parquet::file::serialized_reader::ReadOptionsBuilder;
        let options = ReadOptionsBuilder::new()
            .with_reader_properties(
                ReaderProperties::builder()
                    .set_read_bloom_filter(false)
                    .build(),
            )
            .build();
        let reader = SerializedFileReader::new_with_options(file, options)
            .map_err(|e| format!("Failed reading Parquet file: {}", e))?;
        for row_group in reader.metadata().row_groups() {
            let mut column_bytes = 0i64;
            for column in row_group.columns() {
                if column.uncompressed_size() < 0 || column.compressed_size() < 0 {
                    return Err("Parquet column chunk has an invalid size".to_string());
                }
                column_bytes = column_bytes.saturating_add(column.uncompressed_size());
            }
            if row_group.total_byte_size() < 0 {
                return Err("Parquet row group has an invalid size".to_string());
            }
            if row_group.total_byte_size().max(column_bytes) > limit {
                return Err(parquet_limit_message(limit));
            }
        }
        let capped = CappedFileReader {
            inner: reader,
            limit: limit as u64,
        };
        let iter = parquet::record::reader::RowIter::from_file_into(Box::new(capped));
        Ok(ParquetSource { iter })
    }
}

fn parquet_limit_message(limit: i64) -> String {
    format!("Parquet row group exceeds {} uncompressed bytes", limit)
}

struct CappedFileReader<R: parquet::file::reader::FileReader> {
    inner: R,
    limit: u64,
}

impl<R: parquet::file::reader::FileReader> parquet::file::reader::FileReader
    for CappedFileReader<R>
{
    fn metadata(&self) -> &parquet::file::metadata::ParquetMetaData {
        self.inner.metadata()
    }

    fn num_row_groups(&self) -> usize {
        self.inner.num_row_groups()
    }

    fn get_row_group(
        &self,
        i: usize,
    ) -> parquet::errors::Result<Box<dyn parquet::file::reader::RowGroupReader + '_>> {
        Ok(Box::new(CappedRowGroupReader {
            inner: self.inner.get_row_group(i)?,
            used: Arc::new(AtomicU64::new(0)),
            limit: self.limit,
        }))
    }

    fn get_row_iter(
        &self,
        projection: Option<parquet::schema::types::Type>,
    ) -> parquet::errors::Result<parquet::record::reader::RowIter<'_>> {
        parquet::record::reader::RowIter::from_file(projection, self)
    }
}

struct CappedRowGroupReader<'a> {
    inner: Box<dyn parquet::file::reader::RowGroupReader + 'a>,
    used: Arc<AtomicU64>,
    limit: u64,
}

impl parquet::file::reader::RowGroupReader for CappedRowGroupReader<'_> {
    fn metadata(&self) -> &parquet::file::metadata::RowGroupMetaData {
        self.inner.metadata()
    }

    fn num_columns(&self) -> usize {
        self.inner.num_columns()
    }

    fn get_column_page_reader(
        &self,
        i: usize,
    ) -> parquet::errors::Result<Box<dyn parquet::column::page::PageReader>> {
        Ok(Box::new(CappedPageReader {
            inner: self.inner.get_column_page_reader(i)?,
            used: Arc::clone(&self.used),
            limit: self.limit,
        }))
    }

    fn get_column_bloom_filter(&self, _i: usize) -> Option<&parquet::bloom_filter::Sbbf> {
        None
    }

    fn get_row_iter(
        &self,
        projection: Option<parquet::schema::types::Type>,
    ) -> parquet::errors::Result<parquet::record::reader::RowIter<'_>> {
        parquet::record::reader::RowIter::from_row_group(projection, self)
    }
}

struct CappedPageReader {
    inner: Box<dyn parquet::column::page::PageReader>,
    used: Arc<AtomicU64>,
    limit: u64,
}

impl CappedPageReader {
    fn account(
        &self,
        page: Option<parquet::column::page::Page>,
    ) -> parquet::errors::Result<Option<parquet::column::page::Page>> {
        if let Some(page) = &page {
            let size = page.buffer().len() as u64;
            let total = self
                .used
                .fetch_add(size, Ordering::Relaxed)
                .saturating_add(size);
            if total > self.limit {
                return Err(parquet::errors::ParquetError::General(
                    parquet_limit_message(self.limit as i64),
                ));
            }
        }
        Ok(page)
    }
}

impl Iterator for CappedPageReader {
    type Item = parquet::errors::Result<parquet::column::page::Page>;

    fn next(&mut self) -> Option<Self::Item> {
        parquet::column::page::PageReader::get_next_page(self).transpose()
    }
}

impl parquet::column::page::PageReader for CappedPageReader {
    fn get_next_page(&mut self) -> parquet::errors::Result<Option<parquet::column::page::Page>> {
        let page = self.inner.get_next_page()?;
        self.account(page)
    }

    fn peek_next_page(
        &mut self,
    ) -> parquet::errors::Result<Option<parquet::column::page::PageMetadata>> {
        self.inner.peek_next_page()
    }

    fn skip_next_page(&mut self) -> parquet::errors::Result<()> {
        self.inner.skip_next_page()
    }

    fn supports_deferred_dictionary(&self) -> bool {
        self.inner.supports_deferred_dictionary()
    }

    fn take_deferred_dictionary(
        &mut self,
    ) -> parquet::errors::Result<Option<parquet::column::page::Page>> {
        let page = self.inner.take_deferred_dictionary()?;
        self.account(page)
    }

    fn at_record_boundary(&mut self) -> parquet::errors::Result<bool> {
        self.inner.at_record_boundary()
    }
}

impl RecordSource for ParquetSource {
    fn next_record(&mut self) -> Result<Option<Record>, String> {
        match self.iter.next() {
            None => Ok(None),
            Some(Err(e)) => Err(format!("Failed reading Parquet data: {}", e)),
            Some(Ok(row)) => {
                let json = row.to_json_value();
                Ok(Some(JsonSource::to_record(json)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parquet::data_type::{ByteArray, ByteArrayType};
    use parquet::file::properties::WriterProperties;
    use parquet::file::reader::SerializedFileReader;
    use parquet::file::writer::SerializedFileWriter;
    use parquet::schema::parser::parse_message_type;
    use std::io::Write;

    fn write_parquet(rows: usize, value_len: usize) -> tempfile::NamedTempFile {
        let schema =
            Arc::new(parse_message_type("message rows { required binary v (UTF8); }").unwrap());
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let file = tmp.as_file_mut().try_clone().unwrap();
            let mut writer = SerializedFileWriter::new(
                file,
                schema,
                Arc::new(WriterProperties::builder().build()),
            )
            .unwrap();
            let mut rg = writer.next_row_group().unwrap();
            let mut col = rg.next_column().unwrap().unwrap();
            let values: Vec<ByteArray> = (0..rows)
                .map(|i| ByteArray::from(format!("{:0width$}", i, width = value_len).as_str()))
                .collect();
            col.typed::<ByteArrayType>()
                .write_batch(&values, None, None)
                .unwrap();
            col.close().unwrap();
            rg.close().unwrap();
            writer.close().unwrap();
        }
        tmp.flush().unwrap();
        tmp
    }

    fn drain(source: &mut ParquetSource) -> Result<usize, String> {
        let mut count = 0;
        while source.next_record()?.is_some() {
            count += 1;
        }
        Ok(count)
    }

    #[test]
    fn parquet_footer_size_over_limit_is_rejected() {
        let tmp = write_parquet(100, 64);
        let file = std::fs::File::open(tmp.path()).unwrap();
        let err = ParquetSource::with_row_group_limit(file, 1024)
            .err()
            .expect("row group over limit should be rejected");
        assert!(err.contains("uncompressed bytes"), "{}", err);
        let file = std::fs::File::open(tmp.path()).unwrap();
        let mut source = ParquetSource::with_row_group_limit(file, 1 << 20).unwrap();
        assert_eq!(drain(&mut source).unwrap(), 100);
    }

    #[test]
    fn parquet_decompressed_pages_over_limit_are_rejected() {
        let tmp = write_parquet(100, 64);
        let file = std::fs::File::open(tmp.path()).unwrap();
        let reader = SerializedFileReader::new(file).unwrap();
        let capped = CappedFileReader {
            inner: reader,
            limit: 1024,
        };
        let mut source = ParquetSource {
            iter: parquet::record::reader::RowIter::from_file_into(Box::new(capped)),
        };
        let err = drain(&mut source).unwrap_err();
        assert!(err.contains("uncompressed bytes"), "{}", err);
    }
}
