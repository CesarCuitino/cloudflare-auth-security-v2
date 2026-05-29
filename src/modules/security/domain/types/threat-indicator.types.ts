export type ThreatIndicatorType = 
  | 'ip' 
  | 'domain' 
  | 'hash' 
  | 'user_agent' 
  | 'pattern' 
  | 'email' 
  | 'url';

export type ThreatIndicatorSource = 
  | 'internal' 
  | 'external_feed' 
  | 'manual' 
  | 'automated_detection';
