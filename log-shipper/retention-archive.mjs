export const RETENTION_ARCHIVE_LOG_TARGET = 'tinycloud::retention_archive';
export const RETENTION_ARCHIVE_FAILED_EVENT = 'retention_archive_failed';
export const RETENTION_ARCHIVE_FAILED_MESSAGE = 'retention: read-audit archive failed';

/** Fixed low-cardinality error classes emitted by `archive_error_class` + `transient_error_class`. */
export const RETENTION_ARCHIVE_ERROR_CLASSES = Object.freeze([
  'database',
  'archive_store',
  'archive_integrity',
  'archive_serialize',
  'archive_io',
  'archive_crypto',
  'archive_config',
  'statement_timeout',
  'io',
  'tls',
  'protocol',
  'worker_crashed',
  'sqlstate_57P01',
  'sqlstate_57P02',
  'sqlstate_57P03',
  'sqlstate_57P04',
  'sqlstate_57P05',
  'sqlstate_25P03',
  'sqlstate_08',
  'pool_acquire',
  'sqlstate_57014',
  'sqlstate_40001',
  'sqlstate_40P01',
]);
