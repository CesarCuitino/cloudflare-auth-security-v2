/**
 * 🛡️ SECURITY MODULE - EVENT TYPES CONSTANTS
 * Tipos de eventos de autenticación y seguridad
 */

export const AUTH_EVENT_TYPES = [
  // Eventos de Autenticación Normal
  'LOGIN_SUCCESS',
  'LOGIN_FAILURE', 
  'LOGOUT',
  
  // Eventos de Gestión de Credenciales
  'PASSWORD_RESET',
  'PASSWORD_CHANGE',
  
  // Eventos de Multi-Factor Authentication
  'MFA_CHALLENGE',
  'MFA_SUCCESS',
  'MFA_FAILURE',
  
  // Eventos de Verificación y Registro
  'EMAIL_VERIFICATION',
  'USER_REGISTERED',
  
  // Eventos de Gestión de Cuenta
  'ACCOUNT_LOCKED',
  'ACCOUNT_UNLOCKED',
  'ROLE_CHANGED',
  'STATUS_CHANGED',
] as const;

export const SECURITY_EVENT_TYPES = [
  // Ataques de Autenticación (9 tipos)
  'BRUTE_FORCE_ATTEMPT',
  'CREDENTIAL_STUFFING',
  'PASSWORD_SPRAYING',
  'ACCOUNT_ENUMERATION',
  'INVALID_JWT_ACCESS',
  'JWT_REPLAY_ATTACK',
  'SESSION_HIJACKING',
  'PRIVILEGE_ESCALATION',
  'ADMIN_IMPERSONATION',

  // Ataques de Inyección (7 tipos)
  'SQL_INJECTION_ATTEMPT',
  'NOSQL_INJECTION_ATTEMPT',
  'LDAP_INJECTION_ATTEMPT',
  'COMMAND_INJECTION_ATTEMPT',
  'CODE_INJECTION_ATTEMPT',
  'XPATH_INJECTION_ATTEMPT',
  'XXE_INJECTION_ATTEMPT',

  // Ataques XSS y Client-Side (6 tipos)
  'XSS_ATTEMPT',
  'REFLECTED_XSS_ATTEMPT',
  'STORED_XSS_ATTEMPT',
  'DOM_XSS_ATTEMPT',
  'CLICKJACKING_ATTEMPT',
  'IFRAME_INJECTION',

  // Ataques de Traversal y Acceso (7 tipos)
  'PATH_TRAVERSAL_ATTEMPT',
  'DIRECTORY_TRAVERSAL',
  'LFI_ATTEMPT',
  'RFI_ATTEMPT',
  'UNAUTHORIZED_ACCESS',
  'SENSITIVE_DATA_ACCESS',
  'CONFIG_FILE_ACCESS',

  // Ataques de Red y Protocolo (7 tipos)
  'CSRF_VIOLATION',
  'CORS_VIOLATION',
  'RATE_LIMIT_EXCEEDED',
  'DDoS_ATTEMPT',
  'SLOWLORIS_ATTACK',
  'HTTP_SMUGGLING',
  'HOST_HEADER_INJECTION',

  // Ataques de Reconocimiento (6 tipos)
  'PORT_SCANNING',
  'VULNERABILITY_SCANNING',
  'WEB_CRAWLING_MALICIOUS',
  'FINGERPRINTING_ATTEMPT',
  'INFORMATION_DISCLOSURE',
  'ROBOTS_TXT_ABUSE',

  // Ataques Especializados (7 tipos)
  'API_ABUSE',
  'GRAPHQL_INTROSPECTION',
  'WEBHOOK_MANIPULATION',
  'DESERIALIZATION_ATTACK',
  'PROTOTYPE_POLLUTION',
  'TEMPLATE_INJECTION',

  // Ataques de Archivo y Upload (5 tipos)
  'MALICIOUS_FILE_UPLOAD',
  'FILE_INCLUSION_ATTACK',
  'ARCHIVE_BOMB',
  'VIRUS_UPLOAD',
  'SCRIPT_UPLOAD',

  // Ataques de Business Logic (4 tipos)
  'BUSINESS_LOGIC_BYPASS',
  'WORKFLOW_MANIPULATION',
  'PRICE_MANIPULATION',
  'SUBSCRIPTION_ABUSE',

  // Ataques de Infraestructura (5 tipos)
  'SUBDOMAIN_TAKEOVER',
  'DNS_POISONING',
  'SSL_STRIPPING',
  'CERTIFICATE_PINNING_BYPASS',
  'CACHE_POISONING',

  // Eventos Misceláneos de Seguridad (8 tipos)
  'SUSPICIOUS_ACTIVITY',
  'ANOMALOUS_BEHAVIOR',
  'THREAT_INTELLIGENCE_MATCH',
  'REPUTATION_BLACKLIST',
  'GEO_BLOCKING_VIOLATION',
  'TIME_BASED_ATTACK',
  'FREQUENCY_ANALYSIS_ALERT',
  'PATTERN_ANOMALY',
] as const;

export const ALL_EVENT_TYPES = [...AUTH_EVENT_TYPES, ...SECURITY_EVENT_TYPES] as const;

export const EVENT_CATEGORIES = ['AUTH', 'SECURITY'] as const;


/**
 * 🛡️ SECURITY MODULE - EVENT OUTCOMES CONSTANTS
 * Constantes para los resultados/outcomes de eventos de seguridad
 */

/**
 * Posibles outcomes de eventos de seguridad
 */
export const EVENT_OUTCOMES = {
  SUCCESS: 'SUCCESS',
  FAILURE: 'FAILURE', 
  BLOCKED: 'BLOCKED',
  MITIGATED: 'MITIGATED',
  SUSPICIOUS: 'SUSPICIOUS',
  DENIED: 'DENIED',
  ALLOWED: 'ALLOWED',
  ESCALATED: 'ESCALATED',
  CONTAINED: 'CONTAINED',
  RESOLVED: 'RESOLVED'
} as const;

/**
 * Array de valores válidos para outcomes
 */
export const EVENT_OUTCOME_VALUES = Object.values(EVENT_OUTCOMES);

/**
 * Categorización de outcomes por criticidad
 */
export const EVENT_OUTCOME_CRITICALITY = {
  [EVENT_OUTCOMES.SUCCESS]: 'low',
  [EVENT_OUTCOMES.ALLOWED]: 'low',
  [EVENT_OUTCOMES.FAILURE]: 'medium',
  [EVENT_OUTCOMES.SUSPICIOUS]: 'medium', 
  [EVENT_OUTCOMES.DENIED]: 'medium',
  [EVENT_OUTCOMES.BLOCKED]: 'high',
  [EVENT_OUTCOMES.MITIGATED]: 'high',
  [EVENT_OUTCOMES.ESCALATED]: 'high',
  [EVENT_OUTCOMES.CONTAINED]: 'critical',
  [EVENT_OUTCOMES.RESOLVED]: 'low'
} as const;

/**
 * Descripciones de outcomes
 */
export const EVENT_OUTCOME_DESCRIPTIONS = {
  [EVENT_OUTCOMES.SUCCESS]: 'Operación completada exitosamente',
  [EVENT_OUTCOMES.FAILURE]: 'Operación falló - posible intento malicioso',
  [EVENT_OUTCOMES.BLOCKED]: 'Acceso bloqueado por política de seguridad',
  [EVENT_OUTCOMES.MITIGATED]: 'Amenaza detectada y mitigada automáticamente',
  [EVENT_OUTCOMES.SUSPICIOUS]: 'Actividad sospechosa detectada - requiere análisis',
  [EVENT_OUTCOMES.DENIED]: 'Acceso denegado por permisos insuficientes',
  [EVENT_OUTCOMES.ALLOWED]: 'Acceso permitido tras validación',
  [EVENT_OUTCOMES.ESCALATED]: 'Incidente escalado a equipo de seguridad',
  [EVENT_OUTCOMES.CONTAINED]: 'Amenaza contenida - impacto limitado',
  [EVENT_OUTCOMES.RESOLVED]: 'Incidente resuelto completamente'
} as const;

/**
 * Outcomes que requieren acción inmediata
 */
export const OUTCOMES_REQUIRING_IMMEDIATE_ACTION = [
  EVENT_OUTCOMES.BLOCKED,
  EVENT_OUTCOMES.MITIGATED,
  EVENT_OUTCOMES.ESCALATED,
  EVENT_OUTCOMES.CONTAINED
] as const;

/**
 * Outcomes que indican éxito/normalidad
 */
export const SUCCESSFUL_OUTCOMES = [
  EVENT_OUTCOMES.SUCCESS,
  EVENT_OUTCOMES.ALLOWED,
  EVENT_OUTCOMES.RESOLVED
] as const;

/**
 * Outcomes que indican problemas de seguridad
 */
export const SECURITY_CONCERN_OUTCOMES = [
  EVENT_OUTCOMES.FAILURE,
  EVENT_OUTCOMES.BLOCKED,
  EVENT_OUTCOMES.SUSPICIOUS,
  EVENT_OUTCOMES.DENIED,
  EVENT_OUTCOMES.MITIGATED,
  EVENT_OUTCOMES.ESCALATED,
  EVENT_OUTCOMES.CONTAINED
] as const;

/**
 * Mapeo de outcomes a códigos HTTP sugeridos
 */
export const OUTCOME_TO_HTTP_STATUS = {
  [EVENT_OUTCOMES.SUCCESS]: 200,
  [EVENT_OUTCOMES.ALLOWED]: 200,
  [EVENT_OUTCOMES.RESOLVED]: 200,
  [EVENT_OUTCOMES.FAILURE]: 400,
  [EVENT_OUTCOMES.DENIED]: 403,
  [EVENT_OUTCOMES.BLOCKED]: 403,
  [EVENT_OUTCOMES.SUSPICIOUS]: 400,
  [EVENT_OUTCOMES.MITIGATED]: 200,
  [EVENT_OUTCOMES.ESCALATED]: 429,
  [EVENT_OUTCOMES.CONTAINED]: 503
} as const;

/**
 * Colores para visualización de outcomes
 */
export const OUTCOME_COLORS = {
  [EVENT_OUTCOMES.SUCCESS]: '#10B981', // green
  [EVENT_OUTCOMES.ALLOWED]: '#10B981', // green
  [EVENT_OUTCOMES.RESOLVED]: '#10B981', // green
  [EVENT_OUTCOMES.FAILURE]: '#F59E0B', // amber
  [EVENT_OUTCOMES.SUSPICIOUS]: '#F59E0B', // amber
  [EVENT_OUTCOMES.DENIED]: '#EF4444', // red
  [EVENT_OUTCOMES.BLOCKED]: '#EF4444', // red
  [EVENT_OUTCOMES.MITIGATED]: '#8B5CF6', // purple
  [EVENT_OUTCOMES.ESCALATED]: '#EC4899', // pink
  [EVENT_OUTCOMES.CONTAINED]: '#DC2626' // dark red
} as const;

/**
 * 🛡️ SECURITY MODULE - THREAT LEVELS CONSTANTS
 * Niveles de amenaza del dominio de seguridad
 */

export const SECURITY_LEVEL = {
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
} as const;

export const THREAT_LEVELS = ['low', 'medium', 'high', 'critical'] as const;


// Configuración por defecto de rate limiting
export const DEFAULT_RATE_LIMIT_WINDOW_MS = 60000;
export const DEFAULT_RATE_LIMIT_MAX_REQUESTS = 100;

/**
 * 🛡️ SECURITY MODULE - PATTERN TYPES CONSTANTS
 * Tipos de patrones de ataque para análisis de amenazas
 */

export const ATTACK_CATEGORIES = [
  'SQL_INJECTION',
  'XSS',
  'COMMAND_INJECTION',
  'PATH_TRAVERSAL',
  'LDAP_INJECTION',
  'NOSQL_INJECTION',
  'GRAPHQL_ABUSE',
  'USER_AGENT_ABUSE',
  'HEADER_MANIPULATION',
  'ENDPOINT_ABUSE',
  'BYPASS_ATTEMPT'
] as const;

export const PATTERN_TYPES = [
  'coordinated_attack',
  'distributed_brute_force',
  'reconnaissance_campaign',
  'injection_attempt_pattern',
  'privilege_escalation_chain',
  'data_exfiltration_pattern',
  'bot_network_activity',
  'suspicious_user_behavior',
  'privilege_escalation',
  'evasion',
] as const;

export const DEVICE_CATEGORIES = [
  'mobile',
  'tablet', 
  'desktop',
  'bot',
  'console',
  'smarttv',
  'wearable',
  'xr',
  'embedded',
  'unknown'
] as const;

export const CONNECTION_TYPES = [
  'direct',
  'proxy',
  'vpn',
  'tor',
  'cloud_provider',
  'datacenter',
  'unknown'
] as const;
