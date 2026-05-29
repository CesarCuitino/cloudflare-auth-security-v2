/**
 * 🛡️ SECURITY MODULE - DRIZZLE SECURITY EVENT REPOSITORY
 * Implementación del repositorio de eventos de seguridad usando Drizzle ORM
 */

import { eq, and, gt, lt, desc, sql } from 'drizzle-orm';
import type { ISecurityEventRepository } from '../../domain/interfaces/repository.interfaces';
import type { SecurityEventSnapshot } from '../../domain/entities';
import type { EventType, ThreatLevel } from '../../domain/types';
import { 
  securityEventsTable,
  securityEventInsertSchema 
} from '@/db/Drizzle.sqlite.schema';

export class DrizzleSecurityEventRepository implements ISecurityEventRepository {
  
  constructor(private db: any) {}

  /**
   * Guarda un evento de seguridad
   */
  async save(event: SecurityEventSnapshot): Promise<SecurityEventSnapshot> {
    try {
      // Validar datos usando el schema de Drizzle
      const validatedEvent = securityEventInsertSchema.parse({
        id: event.id,
        eventType: event.eventType,
        eventCategory: event.eventCategory,
        outcome: event.outcome,
        ipAddress: event.ipAddress,
        userAgent: event.userAgent || 'unknown',
        url: event.url,
        endpoint: event.endpoint,
        method: event.method,
        requestPayloadHash: event.requestPayloadHash,
        requestPayloadSize: event.requestPayloadSize,
        requestContentType: event.requestContentType,
        headersFingerprint: event.headersFingerprint,
        headersSafeMetadata: event.headersSafeMetadata,
        headersSensitiveCount: event.headersSensitiveCount || 0,
        sessionMetadataHash: event.sessionMetadataHash,
        sessionSafeFlags: event.sessionSafeFlags,
        failureReason: event.failureReason,
        blockReason: event.blockReason,
        mitigationAction: event.mitigationAction,
        mfaVerified: event.mfaVerified,
        browserName: event.browserName,
        browserVersion: event.browserVersion,
        browserMajor: event.browserMajor,
        osName: event.osName,
        osVersion: event.osVersion,
        engineName: event.engineName,
        engineVersion: event.engineVersion,
        deviceVendor: event.deviceVendor,
        deviceModel: event.deviceModel,
        deviceCategory: event.deviceCategory,
        cpu: event.cpu,
        isBot: event.isBot,
        isMobile: event.isMobile,
        isTablet: event.isTablet,
        isDesktop: event.isDesktop,
        isSmartTV: event.isSmartTV,
        isConsole: event.isConsole,
        isWearable: event.isWearable,
        isXR: event.isXR,
        isEmbedded: event.isEmbedded,
        connectionType: event.connectionType,
        isAnonymized: event.isAnonymized,
        networkProvider: event.networkProvider,
        networkConfidence: event.networkConfidence,
        threatLevel: event.threatLevel,
        riskScore: event.riskScore,
        suspicious: event.suspicious,
        fingerprintHash: event.fingerprintHash,
        blocked: event.blocked,
        confidenceScore: event.confidenceScore,
        attackSignature: event.attackSignature,
        maliciousPattern: event.maliciousPattern,
        userId: event.userId,
        sessionId: event.sessionId,
        geolocation: event.geolocation,
        responseTime: event.responseTime,
        createdAt: event.createdAt || new Date(),
      });

      await this.db
        .insert(securityEventsTable)
        .values(validatedEvent)
        .onConflictDoUpdate({
          target: securityEventsTable.id,
          set: validatedEvent,
        });

      return event;
    } catch (error) {
      console.error('Error saving security event:', error);
      throw new Error('Failed to save security event');
    }
  }

  /**
   * Busca un evento por ID
   */
  async findById(id: string): Promise<SecurityEventSnapshot | null> {
    try {
      const result = await this.db
        .select()
        .from(securityEventsTable)
        .where(eq(securityEventsTable.id, id))
        .limit(1);

      if (result.length === 0) return null;

      return this.mapToSecurityEventSnapshot(result[0]);
    } catch (error) {
      console.error('Error finding security event by ID:', error);
      return null;
    }
  }

  /**
   * Busca eventos por dirección IP
   */
  async findByIpAddress(ipAddress: string, limit = 100): Promise<SecurityEventSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(securityEventsTable)
        .where(eq(securityEventsTable.ipAddress, ipAddress))
        .orderBy(desc(securityEventsTable.createdAt))
        .limit(limit);

      return results.map((row: any) => this.mapToSecurityEventSnapshot(row));
    } catch (error) {
      console.error('Error finding security events by IP:', error);
      return [];
    }
  }

  /**
   * Busca eventos por tipo
   */
  async findByEventType(eventType: EventType, limit = 100): Promise<SecurityEventSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(securityEventsTable)
        .where(eq(securityEventsTable.eventType, eventType))
        .orderBy(desc(securityEventsTable.createdAt))
        .limit(limit);

      return results.map((row: any) => this.mapToSecurityEventSnapshot(row));
    } catch (error) {
      console.error('Error finding security events by type:', error);
      return [];
    }
  }

  /**
   * Busca eventos en un rango de tiempo
   */
  async findByTimeRange(startDate: Date, endDate: Date): Promise<SecurityEventSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(securityEventsTable)
        .where(
          and(
            gt(securityEventsTable.createdAt, startDate),
            lt(securityEventsTable.createdAt, endDate)
          )
        )
        .orderBy(desc(securityEventsTable.createdAt));

      return results.map((row: any) => this.mapToSecurityEventSnapshot(row));
    } catch (error) {
      console.error('Error finding security events by time range:', error);
      return [];
    }
  }

  /**
   * Busca actividades sospechosas
   */
  async findSuspiciousActivities(threshold = 50): Promise<SecurityEventSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(securityEventsTable)
        .where(
          and(
            eq(securityEventsTable.suspicious, true),
            gt(securityEventsTable.riskScore, threshold)
          )
        )
        .orderBy(desc(securityEventsTable.createdAt))
        .limit(1000);

      return results.map((row: any) => this.mapToSecurityEventSnapshot(row));
    } catch (error) {
      console.error('Error finding suspicious activities:', error);
      return [];
    }
  }

  /**
   * Busca eventos por outcome
   */
  async findByOutcome(outcome: string, limit = 100): Promise<SecurityEventSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(securityEventsTable)
        .where(eq(securityEventsTable.outcome, outcome))
        .orderBy(desc(securityEventsTable.createdAt))
        .limit(limit);

      return results.map((row: any) => this.mapToSecurityEventSnapshot(row));
    } catch (error) {
      console.error('Error finding events by outcome:', error);
      return [];
    }
  }

  /**
   * Busca eventos por nivel de amenaza
   */
  async findByThreatLevel(threatLevel: ThreatLevel, limit = 100): Promise<SecurityEventSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(securityEventsTable)
        .where(eq(securityEventsTable.threatLevel, threatLevel))
        .orderBy(desc(securityEventsTable.createdAt))
        .limit(limit);

      return results.map((row: any) => this.mapToSecurityEventSnapshot(row));
    } catch (error) {
      console.error('Error finding events by threat level:', error);
      return [];
    }
  }

  /**
   * Busca eventos correlacionados (simplificado)
   */
  async findCorrelatedEvents(eventId: string): Promise<SecurityEventSnapshot[]> {
    try {
      // Implementación básica: buscar eventos similares por IP en las últimas 24h
      const targetEvent = await this.findById(eventId);
      if (!targetEvent) return [];

      const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);
      
      const results = await this.db
        .select()
        .from(securityEventsTable)
        .where(
          and(
            eq(securityEventsTable.ipAddress, targetEvent.ipAddress),
            gt(securityEventsTable.createdAt, oneDayAgo),
            sql`${securityEventsTable.id} != ${eventId}`
          )
        )
        .orderBy(desc(securityEventsTable.createdAt))
        .limit(50);

      return results.map((row: any) => this.mapToSecurityEventSnapshot(row));
    } catch (error) {
      console.error('Error finding correlated events:', error);
      return [];
    }
  }

  /**
   * Cuenta eventos en un rango de tiempo
   */
  async countEventsByTimeRange(startDate: Date, endDate: Date): Promise<number> {
    try {
      const result = await this.db
        .select({ count: sql<number>`count(*)` })
        .from(securityEventsTable)
        .where(
          and(
            gt(securityEventsTable.createdAt, startDate),
            lt(securityEventsTable.createdAt, endDate)
          )
        );

      return result[0]?.count || 0;
    } catch (error) {
      console.error('Error counting events by time range:', error);
      return 0;
    }
  }

  /**
   * Obtiene los endpoints más atacados
   */
  async getTopAttackedEndpoints(timeRange: { start: Date; end: Date }, limit = 10): Promise<Array<{ endpoint: string; count: number }>> {
    try {
      const results = await this.db
        .select({
          endpoint: securityEventsTable.endpoint,
          count: sql<number>`count(*)`
        })
        .from(securityEventsTable)
        .where(
          and(
            gt(securityEventsTable.createdAt, timeRange.start),
            lt(securityEventsTable.createdAt, timeRange.end),
            eq(securityEventsTable.blocked, true)
          )
        )
        .groupBy(securityEventsTable.endpoint)
        .orderBy(desc(sql`count(*)`))
        .limit(limit);

      return results.map((row: any) => ({
        endpoint: row.endpoint,
        count: row.count
      }));
    } catch (error) {
      console.error('Error getting top attacked endpoints:', error);
      return [];
    }
  }

  /**
   * Mapea un row de base de datos a SecurityEventSnapshot
   */
  private mapToSecurityEventSnapshot(row: any): SecurityEventSnapshot {
    return {
      id: row.id,
      eventType: row.eventType,
      eventCategory: row.eventCategory,
      outcome: row.outcome,
      ipAddress: row.ipAddress,
      userAgent: row.userAgent,
      url: row.url,
      endpoint: row.endpoint,
      method: row.method,
      requestPayloadHash: row.requestPayloadHash,
      requestPayloadSize: row.requestPayloadSize,
      requestContentType: row.requestContentType,
      headersFingerprint: row.headersFingerprint,
      headersSafeMetadata: row.headersSafeMetadata,
      headersSensitiveCount: row.headersSensitiveCount,
      sessionMetadataHash: row.sessionMetadataHash,
      sessionSafeFlags: row.sessionSafeFlags,
      failureReason: row.failureReason,
      blockReason: row.blockReason,
      mitigationAction: row.mitigationAction,
      mfaVerified: row.mfaVerified,
      browserName: row.browserName,
      browserVersion: row.browserVersion,
      browserMajor: row.browserMajor,
      osName: row.osName,
      osVersion: row.osVersion,
      engineName: row.engineName,
      engineVersion: row.engineVersion,
      deviceVendor: row.deviceVendor,
      deviceModel: row.deviceModel,
      deviceCategory: row.deviceCategory,
      cpu: row.cpu,
      isBot: row.isBot,
      isMobile: row.isMobile,
      isTablet: row.isTablet,
      isDesktop: row.isDesktop,
      isSmartTV: row.isSmartTV,
      isConsole: row.isConsole,
      isWearable: row.isWearable,
      isXR: row.isXR,
      isEmbedded: row.isEmbedded,
      connectionType: row.connectionType,
      isAnonymized: row.isAnonymized,
      networkProvider: row.networkProvider,
      networkConfidence: row.networkConfidence,
      threatLevel: row.threatLevel,
      riskScore: row.riskScore,
      suspicious: row.suspicious,
      fingerprintHash: row.fingerprintHash,
      blocked: row.blocked,
      confidenceScore: row.confidenceScore,
      attackSignature: row.attackSignature,
      maliciousPattern: row.maliciousPattern,
      userId: row.userId,
      sessionId: row.sessionId,
      geolocation: row.geolocation,
      responseTime: row.responseTime,
      createdAt: new Date(row.createdAt),
    };
  }
}
