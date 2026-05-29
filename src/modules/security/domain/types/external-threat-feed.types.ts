// =====================
// TIPOS DE DOMINIO
// =====================
export type ExternalThreatFeedType = 
  | 'ip_reputation' 
  | 'malware_hash' 
  | 'domain_blacklist' 
  | 'url_blacklist' 
  | 'email_blacklist';

export type ExternalThreatFeedStatus = 
  | 'active' 
  | 'disabled' 
  | 'error' 
  | 'pending';

export type FeedEffectivenessLevel = 
  | 'poor'     // < 30%
  | 'fair'     // 30-59%
  | 'good'     // 60-79%
  | 'excellent'; // >= 80%

export type FeedLifecycleStage = 
  | 'new'        // Recién creado, en período de gracia
  | 'active'     // Funcionando normalmente
  | 'stale'      // Sin actualizaciones por 30+ días
  | 'deprecated'; // Sin actualizaciones por 90+ días
