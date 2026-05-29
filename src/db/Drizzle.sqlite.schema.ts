import { sql } from 'drizzle-orm';
import { sqliteTable, text, integer, index } from 'drizzle-orm/sqlite-core';
import { createInsertSchema, createSelectSchema } from 'drizzle-zod';
import {
  USER_STATUS,
  USER_STATUS_VALUES,
  USER_ROLE_VALUES,
  USER_ROLE,
  
} from '@/modules/user/domain/constants/user.constants';
import {
  THREAT_LEVELS,
  PATTERN_TYPES,
  EVENT_OUTCOME_VALUES,
  ALL_EVENT_TYPES
} from '@/modules/security/domain/constants/security.constants';

// Validación: Asegúrate que EVENT_OUTCOME_VALUES sea una tupla
// Si no lo es, crea una tupla aquí para evitar el error de tipo
export const EVENT_OUTCOME_VALUES_TUPLE = [
  "SUCCESS",
  "FAILURE",
  "BLOCKED",
  "MITIGATED",
  "SUSPICIOUS",
  "DENIED",
  "ALLOWED",
  "ESCALATED",
  "CONTAINED",
  "RESOLVED"
] as [string, ...string[]];

/**
 * Drizzle schema for the 'users' table.
 * This is the single source of truth for the user table structure.
 */
export const usersTable = sqliteTable('users', {
  id: text('id').primaryKey(),
  email: text('email').notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  role: text('role', { enum: USER_ROLE_VALUES }).notNull().default(USER_ROLE.GUEST),
  status: text('status', { enum: USER_STATUS_VALUES })
    .notNull()
    .default(USER_STATUS.PENDING_VERIFICATION),
  emailVerifiedAt: integer('email_verified_at', { mode: 'timestamp_ms' }),
  failedLoginAttempts: integer('failed_login_attempts').notNull().default(0),
  lockedUntil: integer('locked_until', { mode: 'timestamp_ms' }),
  passwordChangedAt: integer('password_changed_at', { mode: 'timestamp_ms' }),
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
});

export const userProfilesTable = sqliteTable('user_profiles', {
  id: text('id').primaryKey().notNull(),
  userId: text('user_id')
    .notNull()
    .unique()
    .references(() => usersTable.id, { onDelete: 'cascade' }),
  name: text('name'), // Nombre del usuario
  phone: text('phone'), // Número de teléfono
  country: text('country'), // País
  language: text('language').notNull().default('es_ES'),
  timezone: text('timezone').notNull().default('America/Santiago'),
  avatarUrl: text('avatar_url'), // URL de la foto de perfil
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
});

export const mfaTable = sqliteTable('mfa', {
  id: text('id').primaryKey().notNull(),
  userId: text('user_id')
    .notNull()
    .references(() => usersTable.id, { onDelete: 'cascade' }),
  mfaEnabled: integer('mfa_enabled', { mode: 'boolean' }).notNull().default(false),
  mfaType: text('mfa_type'), // 'totp', 'sms', 'email', etc.
  mfaSecret: text('mfa_secret'), // Encriptado, para TOTP
  mfaBackupCodes: text('mfa_backup_codes'), // JSON array encriptado
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
});

export const oauthProvidersTable = sqliteTable('oauth_providers', {
  id: text('id').primaryKey().notNull(),
  userId: text('user_id')
    .notNull()
    .references(() => usersTable.id, { onDelete: 'cascade' }),
  provider: text('provider').notNull(), // 'google', 'facebook', etc.
  providerId: text('provider_id').notNull().unique(), // ID del usuario en el proveedor
  avatarUrl: text('avatar_url'), //
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
});

/**
 * tokens table
 */
export const tokensTable = sqliteTable('tokens', {
  id: text('id').primaryKey().notNull(),
  userId: text('user_id')
    .notNull()
    .references(() => usersTable.id, { onDelete: 'cascade' }),
  token: text('token').notNull().unique(),
  type: text('type').notNull(), // 'emailVerification', 'passwordReset', 'refresh'
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  lastUsedAt: integer('last_used_at', { mode: 'timestamp_ms' }), // Nullable: última vez que se usó el token
  revoked: integer('revoked', { mode: 'boolean' }).notNull().default(false), // Para refresh tokens
  deviceInfo: text('device_info'), // Opcional: para refresh tokens
  userAgent: text('user_agent'),
  ipAddress: text('ip_address'), // Opcional: para seguridad
  revokedAt: integer('revoked_at', { mode: 'timestamp_ms' }), // Opcional: para refresh tokens
});

/**
 * Tabla de desafíos MFA (códigos temporales, TOTP, etc)
 */
export const mfaChallengesTable = sqliteTable('mfa_challenges', {
  id: text('id').primaryKey().notNull(),
  userId: text('user_id')
    .notNull()
    .references(() => usersTable.id, { onDelete: 'cascade' }),
  type: text('type').notNull(), // 'totp', 'sms', 'email'
  code: text('code').notNull(),
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }).notNull(),
  used: integer('used', { mode: 'boolean' }).notNull().default(false),
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
});
// ========================================================================================
// TABLAS DE SEGURIDAD AVANZADA - SISTEMA DE DETECCIÓN DE AMENAZAS
// ========================================================================================

/**
 * Tabla principal de eventos de seguridad
 * Registra todos los intentos de ataque detectados automáticamente
  outcome: text('outcome', {enum: EVENT_OUTCOME_VALUES_TUPLE}).notNull(),
/**
 * Tabla expandida de eventos de seguridad
 * Integra todos los datos de RequestSecurityUtils para análisis completo
 */
export const securityEventsTable = sqliteTable('security_events', {
  id: text('id').primaryKey().notNull(),
  
  // ============== DATOS BÁSICOS DEL REQUEST ==============
  eventType: text('event_type', { 
    enum: ALL_EVENT_TYPES 
  }).notNull(),
  eventCategory: text('event_category', { 
    enum: ['AUTH', 'SECURITY'] 
  }).notNull().$default(() => 'AUTH'),
  outcome: text('outcome', {enum: EVENT_OUTCOME_VALUES_TUPLE}).notNull(),

  ipAddress: text('ip_address').notNull(),
  userAgent: text('user_agent').notNull().default('unknown'),
  url: text('url').notNull(),
  endpoint: text('endpoint').notNull(),
  method: text('method').notNull(),

  requestPayloadHash: text('request_payload_hash'), // SHA-256 del payload completo
  requestPayloadSize: integer('request_payload_size'), // Tamaño en bytes
  requestContentType: text('request_content_type'), // Content-Type del request
  
  headersFingerprint: text('headers_fingerprint'), // SHA-256 de todos los headers
  headersSafeMetadata: text('headers_safe_metadata'), // JSON con headers no sensibles únicamente
  headersSensitiveCount: integer('headers_sensitive_count').notNull().default(0), // Número de headers sensibles detectados
  
  sessionMetadataHash: text('session_metadata_hash'), // SHA-256 de metadatos completos
  sessionSafeFlags: text('session_safe_flags'), // JSON con flags booleanos no sensibles
  
  // ============== CAMPOS ÚNICOS DE SESSIONS QUE SÍ APORTAN ==============
  failureReason: text('failure_reason'), // Para FAILURE outcomes
  blockReason: text('block_reason'),     // Para BLOCKED outcomes
  mitigationAction: text('mitigation_action'), // Para MITIGATED outcomes
  mfaVerified: integer('mfa_verified', { mode: 'boolean' }), // Estado MFA
  
  // ============== INFORMACIÓN DEL BROWSER ==============
  browserName: text('browser_name'),
  browserVersion: text('browser_version'),
  browserMajor: text('browser_major'),
  osName: text('os_name'),
  osVersion: text('os_version'),
  engineName: text('engine_name'),
  engineVersion: text('engine_version'),
  deviceVendor: text('device_vendor'),
  deviceModel: text('device_model'),
  deviceCategory: text('device_category', { 
    enum: ['mobile', 'tablet', 'desktop', 'bot', 'console', 'smarttv', 'wearable', 'xr', 'embedded', 'unknown'] 
  }),
  cpu: text('cpu'),
  
  // ============== FLAGS BOOLEANOS DE DISPOSITIVO ==============
  isBot: integer('is_bot', { mode: 'boolean' }).notNull().default(false),
  isMobile: integer('is_mobile', { mode: 'boolean' }).notNull().default(false),
  isTablet: integer('is_tablet', { mode: 'boolean' }).notNull().default(false),
  isDesktop: integer('is_desktop', { mode: 'boolean' }).notNull().default(false),
  isSmartTV: integer('is_smarttv', { mode: 'boolean' }).notNull().default(false),
  isConsole: integer('is_console', { mode: 'boolean' }).notNull().default(false),
  isWearable: integer('is_wearable', { mode: 'boolean' }).notNull().default(false),
  isXR: integer('is_xr', { mode: 'boolean' }).notNull().default(false),
  isEmbedded: integer('is_embedded', { mode: 'boolean' }).notNull().default(false),

  // ============== INFORMACIÓN DE RED Y CONEXIÓN ==============
  connectionType: text('connection_type', {
    enum: ['direct', 'proxy', 'vpn', 'tor', 'cloud_provider', 'datacenter', 'unknown']
  }).default('direct'),
  isAnonymized: integer('is_anonymized', { mode: 'boolean' }).notNull().default(false),
  networkProvider: text('network_provider'), // Nombre del proveedor
  networkConfidence: integer('network_confidence').notNull().default(0), // 0-100
  
  // ============== INFORMACIÓN DE SEGURIDAD ==============
  threatLevel: text('threat_level', { enum: THREAT_LEVELS }).notNull().default('low'),
  riskScore: integer('risk_score').notNull().default(0), // 0-100
  suspicious: integer('suspicious', { mode: 'boolean' }).notNull().default(false),
  fingerprintHash: text('fingerprint_hash'), // Hash del dispositivo/browser
  blocked: integer('blocked', { mode: 'boolean' }).notNull().default(false),
  confidenceScore: integer('confidence_score').notNull().default(50), // 0-100
  attackSignature: text('attack_signature'), // Tipo de ataque detectado
  maliciousPattern: text('malicious_pattern'), // Patrón específico identificado
  
  // ============== RELACIONES ==============
  userId: text('user_id').references(() => usersTable.id, { onDelete: 'set null' }),
  sessionId: text('session_id'), // Para agrupar eventos de la misma sesión
  geolocation: text('geolocation'), // JSON con datos de geolocalización
  responseTime: integer('response_time'), // Tiempo de respuesta en ms
  
  // ============== TIMESTAMPS ==============
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
}, (table) => ({
  // ✅ ÍNDICES OPTIMIZADOS para queries de análisis de patrones
  idxEventTypeCreatedAt: index('idx_security_events_type_created').on(table.eventType, table.createdAt),
  idxPayloadHashCreatedAt: index('idx_security_events_payload_hash').on(table.requestPayloadHash, table.createdAt),
  idxHeadersFingerprintCreatedAt: index('idx_security_events_headers_fingerprint').on(table.headersFingerprint, table.createdAt),
  idxIpAddressThreatLevel: index('idx_security_events_ip_threat').on(table.ipAddress, table.threatLevel),
  idxSuspiciousBlocked: index('idx_security_events_suspicious_blocked').on(table.suspicious, table.blocked),
  idxConnectionTypeAnonymized: index('idx_security_events_connection_anon').on(table.connectionType, table.isAnonymized),
  idxRiskScoreCreatedAt: index('idx_security_events_risk_created').on(table.riskScore, table.createdAt),
}));
/**
 * Tabla para IPs bloqueadas automáticamente
 * Sistema de auto-bloqueo basado en patrones de ataque
 */
export const blockedIpsTable = sqliteTable('blocked_ips', {
  id: text('id').primaryKey().notNull(),
  ipAddress: text('ip_address').notNull().unique(),
  reason: text('reason').notNull(),
  threatLevel: text('threat_level', { enum: THREAT_LEVELS }).notNull().default('medium'),
  blockCount: integer('block_count').notNull().default(1),
  firstBlockedAt: integer('first_blocked_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  lastBlockedAt: integer('last_blocked_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }),
  isPermanent: integer('is_permanent', { mode: 'boolean' }).notNull().default(false),
  whitelistRequested: integer('whitelist_requested', { mode: 'boolean' }).notNull().default(false),
  createdAt: integer('created_at', { mode: 'timestamp_ms' })
    .notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
});

/**
 * Tabla para detectar patrones de ataque coordinados
 * Analiza múltiples eventos para identificar campañas de ataque
 */
export const attackPatternsTable = sqliteTable('attack_patterns', {
  id: text('id').primaryKey().notNull(),
  patternName: text('pattern_name').notNull(),
  patternType: text('pattern_type', { enum: PATTERN_TYPES }).notNull(),
  
  // ✅ MEJORADO: Campos más específicos
  sourceIpCount: integer('source_ip_count').notNull(), // Número de IPs únicas
  sourceIpsHash: text('source_ips_hash').notNull(),    // Hash de las IPs (no texto plano)
  targetEndpoints: text('target_endpoints').notNull(),
  
  attackDuration: integer('attack_duration').notNull(),
  requestCount: integer('request_count').notNull(),
  successRate: integer('success_rate').notNull().default(0),
  
  // ✅ NUEVO: Campos de análisis avanzado
  averageRequestSize: integer('average_request_size'),
  peakRequestsPerMinute: integer('peak_requests_per_minute'),
  uniqueUserAgents: integer('unique_user_agents'),
  geoDistribution: text('geo_distribution'), // JSON con países de origen
  
  mitigationApplied: text('mitigation_applied'),
  status: text('status', { 
    enum: ['active', 'mitigated', 'resolved', 'false_positive'] 
  }).notNull().default('active'),
  severity: text('severity', { enum: THREAT_LEVELS }).notNull().default('medium'),
  
  firstDetectedAt: integer('first_detected_at', { mode: 'timestamp_ms' }).notNull(),
  lastDetectedAt: integer('last_detected_at', { mode: 'timestamp_ms' }).notNull(),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull().default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
});

// ========================================================================================
// TABLAS ADICIONALES PARA THREAT INTELLIGENCE AVANZADA
// ========================================================================================

/**
 * Tabla para indicadores de amenaza
 * Almacena IOCs (Indicators of Compromise) detectados
 */
export const threatIndicatorsTable = sqliteTable('threat_indicators', {
  id: text('id').primaryKey(),
  type: text('type', { 
    enum: ['ip', 'domain', 'hash', 'user_agent', 'pattern', 'email', 'url'] 
  }).notNull(),
  value: text('value').notNull(),
  confidence: integer('confidence').notNull(), // 0-100
  source: text('source', {
    enum: ['internal', 'external_feed', 'manual', 'automated_detection']
  }).notNull().default('internal'),
  threatLevel: text('threat_level', { enum: THREAT_LEVELS }).notNull(),
  description: text('description'), // Descripción del indicador
  tags: text('tags'), // JSON array con etiquetas
  firstSeenAt: integer('first_seen_at', { mode: 'timestamp_ms' }).notNull(),
  lastSeenAt: integer('last_seen_at', { mode: 'timestamp_ms' }).notNull(),
  expiresAt: integer('expires_at', { mode: 'timestamp_ms' }), // Algunos IOCs expiran
  isActive: integer('is_active', { mode: 'boolean' }).notNull().default(true),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
}, (table) => ({
  // Índices críticos para performance
  idxTypeValue: index('idx_threat_indicators_type_value').on(table.type, table.value),
  idxThreatLevelActive: index('idx_threat_indicators_threat_active').on(table.threatLevel, table.isActive),
  idxSourceConfidence: index('idx_threat_indicators_source_confidence').on(table.source, table.confidence),
  idxLastSeenAt: index('idx_threat_indicators_last_seen').on(table.lastSeenAt),
}));

/**
 * Tabla para feeds externos de threat intelligence
 * Gestiona fuentes externas de IOCs y su estado
 */
export const externalThreatFeedsTable = sqliteTable('external_threat_feeds', {
  id: text('id').primaryKey(),
  feedName: text('feed_name').notNull(),
  feedType: text('feed_type', {
    enum: ['ip_reputation', 'malware_hash', 'domain_blacklist', 'url_blacklist', 'email_blacklist']
  }).notNull(),
  feedUrl: text('feed_url'), // URL del feed (si aplica)
  apiKey: text('api_key'), // Clave API encriptada (si aplica)
  updateFrequency: integer('update_frequency').notNull().default(3600), // Segundos entre actualizaciones
  lastUpdateAt: integer('last_update_at', { mode: 'timestamp_ms' }),
  lastSuccessAt: integer('last_success_at', { mode: 'timestamp_ms' }),
  status: text('status', { 
    enum: ['active', 'disabled', 'error', 'pending'] 
  }).notNull().default('active'),
  errorMessage: text('error_message'), // Último error encontrado
  recordCount: integer('record_count').notNull().default(0),
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
  updatedAt: integer('updated_at', { mode: 'timestamp_ms' }).$onUpdate(() => new Date()),
}, (table) => ({
  idxStatusType: index('idx_external_feeds_status_type').on(table.status, table.feedType),
  idxLastUpdate: index('idx_external_feeds_last_update').on(table.lastUpdateAt),
}));

/**
 * Tabla para correlaciones entre eventos de seguridad
 * Identifica relaciones entre eventos aparentemente independientes
 */
export const threatCorrelationsTable = sqliteTable('threat_correlations', {
  id: text('id').primaryKey(),
  correlationType: text('correlation_type', {
    enum: ['temporal', 'spatial', 'behavioral', 'pattern_based', 'indicator_based']
  }).notNull(),
  sourceEventId: text('source_event_id')
    .notNull()
    .references(() => securityEventsTable.id, { onDelete: 'cascade' }),
  targetEventId: text('target_event_id')
    .notNull()
    .references(() => securityEventsTable.id, { onDelete: 'cascade' }),
  attackPatternId: text('attack_pattern_id')
    .references(() => attackPatternsTable.id, { onDelete: 'set null' }),
  confidence: integer('confidence').notNull(), // 0-100
  strength: text('strength', {
    enum: ['weak', 'medium', 'strong', 'critical']
  }).notNull().default('medium'),
  metadata: text('metadata'), // JSON con detalles específicos de la correlación
  analysisMethod: text('analysis_method'), // Método usado para detectar la correlación
  isValidated: integer('is_validated', { mode: 'boolean' }).notNull().default(false),
  validatedBy: text('validated_by'), // Usuario o sistema que validó
  createdAt: integer('created_at', { mode: 'timestamp_ms' }).notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
}, (table) => ({
  idxCorrelationType: index('idx_threat_correlations_type').on(table.correlationType),
  idxSourceTarget: index('idx_threat_correlations_source_target').on(table.sourceEventId, table.targetEventId),
  idxAttackPattern: index('idx_threat_correlations_pattern').on(table.attackPatternId),
  idxConfidenceStrength: index('idx_threat_correlations_conf_strength').on(table.confidence, table.strength),
}));

/**
 * Tabla para métricas básicas de seguridad (SOLO lo esencial)
 * Evita sobrecarga - solo métricas críticas pre-calculadas
 */
export const securityMetricsTable = sqliteTable('security_metrics', {
  id: text('id').primaryKey(),
  metricType: text('metric_type', {
    enum: ['daily_events', 'threat_level_summary', 'top_attacked_endpoints', 'blocked_ips_count']
  }).notNull(),
  period: text('period', {
    enum: ['hourly', 'daily', 'weekly']
  }).notNull(),
  periodStart: integer('period_start', { mode: 'timestamp_ms' }).notNull(),
  periodEnd: integer('period_end', { mode: 'timestamp_ms' }).notNull(),
  value: text('value').notNull(), // JSON con los datos métricos
  calculatedAt: integer('calculated_at', { mode: 'timestamp_ms' }).notNull()
    .default(sql`(strftime('%s', 'now') * 1000)`),
}, (table) => ({
  idxMetricTypePeriod: index('idx_security_metrics_type_period').on(table.metricType, table.period),
  idxPeriodRange: index('idx_security_metrics_period_range').on(table.periodStart, table.periodEnd),
}));

/**
 * Schemas generated by `drizzle-zod`.
 * These schemas are the single source of truth for data shapes that
 * interact directly with the database. They are used for internal
 * validation within repositories and use cases.
 *
 * They should NOT be exposed directly in API responses, as that would
 * tightly couple your API contract to your database structure.
 */

// SELECT schema: Represents the shape of a user object retrieved from the DB.
export const userSelectSchema = createSelectSchema(usersTable).pick({
  id: true,
  email: true,
  passwordHash: true,
  role: true,
  status: true,
  emailVerifiedAt: true,
  createdAt: true,
  updatedAt: true,
  lockedUntil: true,
});

// INSERT schema: Represents the data required to create a new user.
// Incluye el campo role para consistencia con el dominio.
export const userInsertSchema = createInsertSchema(usersTable);

// Token schemas
export const tokenInsertSchema = createInsertSchema(tokensTable);

// ========================================================================================
// SCHEMAS DE SEGURIDAD AVANZADA
// ========================================================================================

// Security Event schemas
export const securityEventInsertSchema = createInsertSchema(securityEventsTable);
export const securityEventSelectSchema = createSelectSchema(securityEventsTable);

// Blocked IP schemas
export const blockedIpInsertSchema = createInsertSchema(blockedIpsTable);
export const blockedIpSelectSchema = createSelectSchema(blockedIpsTable);

// Attack Pattern schemas
export const attackPatternInsertSchema = createInsertSchema(attackPatternsTable);
export const attackPatternSelectSchema = createSelectSchema(attackPatternsTable);

export const threatIndicatorInsertSchema = createInsertSchema(threatIndicatorsTable);
export const threatIndicatorSelectSchema = createSelectSchema(threatIndicatorsTable);

export const externalThreatFeedInsertSchema = createInsertSchema(externalThreatFeedsTable);
export const externalThreatFeedSelectSchema = createSelectSchema(externalThreatFeedsTable);

export const threatCorrelationInsertSchema = createInsertSchema(threatCorrelationsTable);
export const threatCorrelationSelectSchema = createSelectSchema(threatCorrelationsTable);

export const securityMetricInsertSchema = createInsertSchema(securityMetricsTable);
export const securityMetricSelectSchema = createSelectSchema(securityMetricsTable);