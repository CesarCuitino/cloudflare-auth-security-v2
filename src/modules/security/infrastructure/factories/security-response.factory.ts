/**
 * 🛡️ SECURITY MODULE - SECURITY RESPONSE FACTORY
 * Factory para crear respuestas HTTP estandarizadas de seguridad
 */

import { ERROR_CODES } from '@/shared/domain/error-codes';
import type { SecurityAnalysisResult } from '../../domain/types';

export class SecurityResponseFactory {
  
  /**
   * Respuesta para rate limit excedido
   */
  static rateLimitExceeded(retryAfter: number) {
    return {
      success: false,
      error: {
        code: ERROR_CODES.RATE_LIMIT_EXCEEDED.code,
        message: ERROR_CODES.RATE_LIMIT_EXCEEDED.message,
        status: ERROR_CODES.RATE_LIMIT_EXCEEDED.status,
        details: { retryAfter },
        stack: undefined,
      },
    };
  }

  /**
   * Respuesta para violación de seguridad detectada
   */
  static securityViolation(threatAnalysis: SecurityAnalysisResult & { blockId?: string }) {
    return {
      success: false,
      error: {
        code: ERROR_CODES.SECURITY_VIOLATION.code,
        message: ERROR_CODES.SECURITY_VIOLATION.message,
        status: ERROR_CODES.SECURITY_VIOLATION.status,
        details: {
          threatLevel: threatAnalysis.threatLevel,
          confidenceScore: threatAnalysis.confidenceScore,
          attackTypes: threatAnalysis.metadata?.attackTypes || threatAnalysis.detectedCategories,
          reasons: threatAnalysis.recommendations,
          blockId: threatAnalysis.blockId,
        },
        stack: undefined,
      },
    };
  }

  /**
   * Respuesta para IP bloqueada
   */
  static ipBlocked(ipData: {
    ipAddress: string;
    reason: string;
    blockDate: string;
    blockCount: number;
    isPermanent?: boolean;
    expiresAt?: string;
  }) {
    return {
      success: false,
      error: {
        code: ERROR_CODES.IP_BLOCKED.code,
        message: ERROR_CODES.IP_BLOCKED.message,
        status: ERROR_CODES.IP_BLOCKED.status,
        details: ipData,
        stack: undefined,
      },
    };
  }

  /**
   * Respuesta para solicitud sospechosa (permitida pero marcada)
   */
  static suspiciousActivity(details: {
    threatLevel: string;
    confidenceScore: number;
    reasons: string[];
    monitoringId: string;
  }) {
    return {
      success: true,
      warning: {
        code: 'SUSPICIOUS_ACTIVITY_DETECTED',
        message: 'Request marked as suspicious but allowed',
        details,
      },
    };
  }

  /**
   * Respuesta para CORS violation
   */
  static corsViolation(origin: string, allowedOrigins: string[]) {
    return {
      success: false,
      error: {
        code: 'CORS_VIOLATION',
        message: 'Cross-Origin Request Blocked',
        status: 403,
        details: {
          origin,
          allowedOrigins,
          reason: 'Origin not in allowed list',
        },
        stack: undefined,
      },
    };
  }

  /**
   * Respuesta para CSRF violation
   */
  static csrfViolation(details: {
    expectedToken?: string;
    receivedToken?: string;
    origin?: string;
    referer?: string;
  }) {
    return {
      success: false,
      error: {
        code: 'CSRF_VIOLATION',
        message: 'Cross-Site Request Forgery detected',
        status: 403,
        details: {
          reason: 'Invalid or missing CSRF token',
          ...details,
        },
        stack: undefined,
      },
    };
  }

  /**
   * Respuesta para ataque detectado y mitigado
   */
  static attackMitigated(details: {
    attackType: string;
    mitigationApplied: string;
    incidentId: string;
  }) {
    return {
      success: true,
      info: {
        code: 'ATTACK_MITIGATED',
        message: 'Security threat detected and mitigated',
        details,
      },
    };
  }
}
