import { SECURITY_METRIC_CONSTANTS } from "../constants";

export type SecurityMetricType = 
  | 'daily_events' 
  | 'threat_level_summary' 
  | 'top_attacked_endpoints' 
  | 'blocked_ips_count';

export type SecurityMetricPeriod = 
  | 'hourly' 
  | 'daily' 
  | 'weekly';

export type SecurityMetricPriority = 
  | 'low' 
  | 'medium' 
  | 'high';