/**
 * 🛡️ SECURITY MODULE - SECURITY LOGGING SERVICE
 * Servicio especializado para logging de eventos de seguridad
 */

import type { SecurityEvent } from '../../domain/interfaces/repository.interfaces';

export class SecurityLoggingService {
  
  constructor(
    private logger: any, // Logger service
    private securityEventRepository: any // Security event repository
  ) {}

  /**
   * Registra eventos de seguridad con response time
   */
  async logSecurityEventsWithResponseTime(
    events: SecurityEvent[],
    startTime: number
  ): Promise<void> {
    const responseTime = Date.now() - startTime;
    
    for (const event of events) {
      const eventWithResponseTime = {
        ...event,
        responseTime,
        createdAt: new Date(),
      };
      
      try {
        // Persistir en base de datos
        await this.securityEventRepository.save(eventWithResponseTime);
        
        // Log estructurado
        this.logger.info('Security event logged', {
          eventId: event.id,
          eventType: event.eventType,
          threatLevel: event.threatLevel,
          ipAddress: event.ipAddress,
          blocked: event.blocked,
          responseTime,
        });
        
      } catch (error) {
        this.logger.error('Failed to log security event', {
          eventId: event.id,
          error: error instanceof Error ? error.message : 'Unknown error',
        });
      }
    }
  }

  /**
   * Registra un evento de amenaza detectada
   */
  async logThreatDetected(params: {
    threatId: string;
    ipAddress: string;
    threatLevel: string;
    eventType: string;
    confidenceScore: number;
    reasons: string[];
  }): Promise<void> {
    this.logger.warn('Security threat detected', {
      ...params,
      timestamp: new Date().toISOString(),
    });
  }

  /**
   * Registra un bloqueo de IP
   */
  async logIPBlocked(params: {
    ipAddress: string;
    reason: string;
    threatLevel: string;
    isPermanent: boolean;
    expiresAt?: Date;
  }): Promise<void> {
    this.logger.warn('IP address blocked', {
      ...params,
      timestamp: new Date().toISOString(),
    });
  }

  /**
   * Registra identificación de patrón de ataque
   */
  async logAttackPatternIdentified(params: {
    patternId: string;
    patternName: string;
    sourceIpCount: number;
    requestCount: number;
    severity: string;
  }): Promise<void> {
    this.logger.error('Attack pattern identified', {
      ...params,
      timestamp: new Date().toISOString(),
    });
  }

  /**
   * Registra mitigación aplicada
   */
  async logMitigationApplied(params: {
    threatId: string;
    mitigationType: string;
    success: boolean;
    details?: any;
  }): Promise<void> {
    this.logger.info('Security mitigation applied', {
      ...params,
      timestamp: new Date().toISOString(),
    });
  }

  /**
   * Registra análisis de seguridad completado
   */
  async logSecurityAnalysisCompleted(params: {
    analysisId: string;
    duration: number;
    eventsAnalyzed: number;
    threatsDetected: number;
    patternsIdentified: number;
  }): Promise<void> {
    this.logger.info('Security analysis completed', {
      ...params,
      timestamp: new Date().toISOString(),
    });
  }
}
