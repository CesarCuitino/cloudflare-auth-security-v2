export type ThreatCorrelationType = 
  | 'temporal' 
  | 'spatial' 
  | 'behavioral' 
  | 'pattern_based' 
  | 'indicator_based';

export type ThreatCorrelationStrength = 
  | 'weak' 
  | 'medium' 
  | 'strong' 
  | 'critical';

export type ThreatCorrelationPriority = 
  | 'low' 
  | 'medium' 
  | 'high' 
  | 'critical';