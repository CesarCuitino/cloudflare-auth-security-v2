/**
 * 🛡️ SECURITY MODULE - INFRASTRUCTURE SECURITY EVENT FACTORY
 * Factory de infraestructura para crear eventos de seguridad con contexto de Hono
 */

import type { Context } from 'hono';
import type { SecurityEventEntity } from '../../domain/entities';
import type { SecurityAnalysisResult, EventType, ThreatLevel, EventOutcome } from '../../domain/types';
import { DomainSecurityEventFactory } from '../../domain/entities';
import { v4 as uuidv4 } from 'uuid';
import { EVENT_OUTCOMES, IPAddress, ThreatScore } from '../../domain';

/**
 * Factory de infraestructura que extiende la funcionalidad del dominio
 * para manejar contextos específicos de Hono y análisis de amenazas complejos
 */
export class SecurityEventFactory {
  
  /**
   * Crea eventos de seguridad completos a partir de análisis de amenazas
   */
  static async fromThreatAnalysis(params: {
    threatAnalysis: SecurityAnalysisResult;
    context: Context;
    requestData: any;
    sessionId?: string;
  }): Promise<SecurityEventEntity[]> {
    const { threatAnalysis, context, requestData, sessionId } = params;
    
    // Obtener tipos de ataque de los metadatos o categorías detectadas
    const attackTypes = threatAnalysis.metadata?.attackTypes || 
                       threatAnalysis.detectedCategories.map(cat => cat as EventType) ||
                       [];
    
    if (!attackTypes.length) return [];
    
    return attackTypes.map((attackType: EventType) => DomainSecurityEventFactory.create({
      // IDENTIFICACIÓN BÁSICA
      id: uuidv4(),
      eventType: attackType,
      eventCategory: 'SECURITY' as const,
      outcome: threatAnalysis.shouldBlock ? EVENT_OUTCOMES.BLOCKED : EVENT_OUTCOMES.MITIGATED,
      
      // DATOS BÁSICOS DEL REQUEST
      ipAddress: new IPAddress(requestData.ipAddress || context.env?.CF_CONNECTING_IP || 'unknown'),
      userAgent: requestData.userAgent || 'unknown',
      url: context.req.url,
      endpoint: new URL(context.req.url).pathname,
      method: context.req.method,
      
      // DATOS SEGUROS DEL REQUEST
      requestPayloadHash: requestData.requestPayloadHash,
      requestPayloadSize: requestData.requestPayloadSize,
      requestContentType: requestData.requestContentType,
      headersFingerprint: requestData.headersFingerprint,
      headersSafeMetadata: requestData.headersSafeMetadata,
      headersSensitiveCount: requestData.headersSensitiveCount || 0,
      sessionMetadataHash: requestData.sessionMetadataHash,
      sessionSafeFlags: requestData.sessionSafeFlags,
      
      // INFORMACIÓN DEL BROWSER
      browserName: requestData.browserName,
      browserVersion: requestData.browserVersion,
      browserMajor: requestData.browserMajor,
      osName: requestData.osName,
      osVersion: requestData.osVersion,
      engineName: requestData.engineName,
      engineVersion: requestData.engineVersion,
      deviceVendor: requestData.deviceVendor,
      deviceModel: requestData.deviceModel,
      deviceCategory: requestData.deviceCategory,
      cpu: requestData.cpu,
      
      // FLAGS DE DISPOSITIVO
      isBot: requestData.isBot || false,
      isMobile: requestData.isMobile || false,
      isTablet: requestData.isTablet || false,
      isDesktop: requestData.isDesktop || false,
      isSmartTV: requestData.isSmartTV || false,
      isConsole: requestData.isConsole || false,
      isWearable: requestData.isWearable || false,
      isXR: requestData.isXR || false,
      isEmbedded: requestData.isEmbedded || false,
      
      // INFORMACIÓN DE RED
      connectionType: requestData.connectionType || 'direct',
      isAnonymized: requestData.isAnonymized || false,
      networkProvider: requestData.networkProvider,
      networkConfidence: requestData.networkConfidence || 0,
      
      // INFORMACIÓN DE SEGURIDAD
      threatLevel: threatAnalysis.threatLevel,
      riskScore: new ThreatScore(threatAnalysis.confidenceScore),
      suspicious: threatAnalysis.confidenceScore > 50,
      fingerprintHash: requestData.fingerprintHash,
      blocked: threatAnalysis.shouldBlock,
      confidenceScore: threatAnalysis.confidenceScore,
      maliciousPattern: threatAnalysis.recommendations.join('; '),
      
      // METADATA Y RELACIONES
      userId: context.get('userId') || undefined,
      sessionId,
      geolocation: JSON.stringify({
        country: requestData.headers?.['cf-ipcountry'],
        region: requestData.headers?.['cf-region'],
        city: requestData.headers?.['cf-city']
      }),
      responseTime: Date.now() - (context.get('requestStartTime') || Date.now()),
      
      // TIMESTAMPS
      createdAt: new Date(),
    }));
  }

  /**
   * Crea un evento de seguridad simple para logging básico
   */
  static createSimpleEvent(params: {
    eventType: EventType;
    ipAddress: string;
    endpoint: string;
    threatLevel: ThreatLevel;
    blocked: boolean;
    reason?: string;
  }): SecurityEventEntity {
    return DomainSecurityEventFactory.createBasicEvent({
      eventType: params.eventType,
      ipAddress: new IPAddress(params.ipAddress),
      endpoint: params.endpoint,
      url: params.endpoint,
      method: 'GET',
      threatLevel: params.threatLevel,
      riskScore: new ThreatScore(params.blocked ? 90 : 50),
      blocked: params.blocked,
      reason: params.reason,
    });
  }

  /**
   * Crea eventos de autenticación
   */
  static createAuthEvent(params: {
    eventType: EventType;
    ipAddress: string;
    userId?: string;
    outcome: EventOutcome;
    reason?: string;
    context: Context;
  }): SecurityEventEntity {
    return DomainSecurityEventFactory.create({
      eventType: params.eventType,
      eventCategory: 'AUTH',
      outcome: params.outcome,
      ipAddress: new IPAddress(params.ipAddress),
      url: params.context.req.url,
      endpoint: new URL(params.context.req.url).pathname,
      method: params.context.req.method,
      threatLevel: params.outcome === EVENT_OUTCOMES.BLOCKED ? 'high' : 'low',
      blocked: params.outcome === EVENT_OUTCOMES.BLOCKED,
      confidenceScore: params.outcome === EVENT_OUTCOMES.SUCCESS ? 10 : 50,
      userId: params.userId,
      failureReason: params.outcome === EVENT_OUTCOMES.FAILURE ? params.reason : undefined,
      blockReason: params.outcome === EVENT_OUTCOMES.BLOCKED ? params.reason : undefined,
      riskScore: new ThreatScore(params.outcome === EVENT_OUTCOMES.SUCCESS ? 10 : 50),
      createdAt: new Date(),
    });
  }
}
