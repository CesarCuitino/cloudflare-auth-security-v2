/**
 * 🛡️ SECURITY MODULE - APPLICATION DTOS INDEX
 * Exportación centralizada de todos los DTOs de aplicación
 */

// Re-exportar tipos de use cases como DTOs
export type {
  DetectThreatRequestDto,
  DetectThreatResponseDto,
} from '../use-cases/detect-threat.use-case';

export type {
  AnalyzeSecurityPatternsRequestDto,
  AnalyzeSecurityPatternsResponseDto,
} from '../use-cases/analyze-security-patterns.use-case';

export type {
  BlockMaliciousIPRequestDto,
  BlockMaliciousIPResponseDto,
  UnblockIPRequestDto,
  UnblockIPResponseDto,
  GetBlockedIPsRequestDto,
  GetBlockedIPsResponseDto,
} from '../use-cases/block-malicious-ip.use-case';

// DTOs adicionales para servicios
export interface SecurityReportRequestDto {
  timeRange: {
    startDate: Date;
    endDate: Date;
  };
  reportType: 'threat_summary' | 'ip_analysis' | 'pattern_analysis' | 'comprehensive';
  filters?: {
    threatLevels?: string[];
    ipAddresses?: string[];
    eventTypes?: string[];
  };
  options?: {
    includeRecommendations?: boolean;
    includeCharts?: boolean;
    format?: 'json' | 'pdf' | 'csv';
  };
}

export interface SecurityMetricsDto {
  totalEvents: number;
  threatsDetected: number;
  threatsBlocked: number;
  uniqueAttackers: number;
  topAttackTypes: Array<{
    type: string;
    count: number;
    percentage: number;
  }>;
  averageRiskScore: number;
  criticalThreats: number;
}
