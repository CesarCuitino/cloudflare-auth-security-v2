/**
 * 🛡️ SECURITY MODULE - DRIZZLE THREAT INTELLIGENCE REPOSITORY
 * Implementación del repositorio de inteligencia de amenazas usando Drizzle ORM
 */

import { eq, and, gt, lt, desc, sql, inArray } from 'drizzle-orm';
import type { IThreatIntelligenceRepository, IExternalThreatFeedRepository } from '../../domain/interfaces/repository.interfaces';
import { 
  threatIndicatorsTable,
  externalThreatFeedsTable,
  threatCorrelationsTable,
  securityEventsTable
} from '@/db/Drizzle.sqlite.schema';

export class DrizzleThreatIntelligenceRepository implements IThreatIntelligenceRepository, IExternalThreatFeedRepository {
  
  constructor(private db: any) {}

  /**
   * Verifica el score de reputación de una IP
   */
  async checkReputationScore(ipAddress: string): Promise<number> {
    try {
      // Buscar indicadores de amenaza para esta IP
      const indicators = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            eq(threatIndicatorsTable.type, 'ip'),
            eq(threatIndicatorsTable.value, ipAddress),
            eq(threatIndicatorsTable.isActive, true)
          )
        )
        .orderBy(desc(threatIndicatorsTable.confidence));

      if (indicators.length === 0) {
        return 0; // Sin información de reputación
      }

      // Calcular score promedio ponderado por confianza
      let totalScore = 0;
      let totalWeight = 0;

      for (const indicator of indicators) {
        const threatWeight = this.getThreatLevelWeight(indicator.threatLevel);
        const confidence = indicator.confidence;
        const weight = confidence * threatWeight;
        
        totalScore += (confidence * threatWeight);
        totalWeight += weight;
      }

      // Normalizar a 0-100
      const reputationScore = totalWeight > 0 ? Math.round((totalScore / totalWeight)) : 0;
      return Math.min(100, Math.max(0, reputationScore));

    } catch (error) {
      console.error('Error checking reputation score:', error);
      return 0; // Valor seguro por defecto
    }
  }

  /**
   * Verifica si una IP es conocida como maliciosa
   */
  async isKnownMaliciousIP(ipAddress: string): Promise<boolean> {
    try {
      // Buscar indicadores activos de amenaza alta/crítica para esta IP
      const maliciousIndicators = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            eq(threatIndicatorsTable.type, 'ip'),
            eq(threatIndicatorsTable.value, ipAddress),
            eq(threatIndicatorsTable.isActive, true),
            inArray(threatIndicatorsTable.threatLevel, ['high', 'critical'])
          )
        )
        .limit(1);

      return maliciousIndicators.length > 0;

    } catch (error) {
      console.error('Error checking if IP is malicious:', error);
      return false; // Valor seguro por defecto
    }
  }

  /**
   * Reporta actividad maliciosa
   */
  async reportMaliciousActivity(ipAddress: string, evidence: any): Promise<void> {
    try {
      const now = new Date();
      const indicatorId = `threat_${ipAddress}_${now.getTime()}`;

      // Crear indicador de amenaza
      const indicator = {
        id: indicatorId,
        type: 'ip' as const,
        value: ipAddress,
        confidence: this.calculateConfidenceFromEvidence(evidence),
        source: 'automated_detection' as const,
        threatLevel: this.determineThreatLevelFromEvidence(evidence),
        description: this.generateDescriptionFromEvidence(evidence),
        tags: JSON.stringify(this.extractTagsFromEvidence(evidence)),
        firstSeenAt: now,
        lastSeenAt: now,
        expiresAt: this.calculateExpirationDate(evidence),
        isActive: true,
        createdAt: now,
        updatedAt: now,
      };

      // Verificar si ya existe un indicador para esta IP
      const existingIndicator = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            eq(threatIndicatorsTable.type, 'ip'),
            eq(threatIndicatorsTable.value, ipAddress),
            eq(threatIndicatorsTable.isActive, true)
          )
        )
        .limit(1);

      if (existingIndicator.length > 0) {
        // Actualizar indicador existente
        await this.db
          .update(threatIndicatorsTable)
          .set({
            confidence: Math.max(existingIndicator[0].confidence, indicator.confidence),
            threatLevel: this.getHigherThreatLevel(existingIndicator[0].threatLevel, indicator.threatLevel),
            lastSeenAt: now,
            updatedAt: now,
          })
          .where(eq(threatIndicatorsTable.id, existingIndicator[0].id));
      } else {
        // Crear nuevo indicador
        await this.db
          .insert(threatIndicatorsTable)
          .values(indicator);
      }

    } catch (error) {
      console.error('Error reporting malicious activity:', error);
      throw new Error('Failed to report malicious activity');
    }
  }

  // =============================================================================
  // 🔧 MÉTODOS AUXILIARES
  // =============================================================================

  /**
   * Obtiene peso numérico del nivel de amenaza
   */
  private getThreatLevelWeight(threatLevel: string): number {
    const weights = {
      'low': 25,
      'medium': 50,
      'high': 75,
      'critical': 100
    };
    return weights[threatLevel as keyof typeof weights] || 0;
  }

  /**
   * Calcula confianza desde evidencia
   */
  private calculateConfidenceFromEvidence(evidence: any): number {
    if (!evidence) return 50; // Confianza media por defecto

    let confidence = 50;

    // Factores que aumentan la confianza
    if (evidence.blockedCount && evidence.blockedCount > 5) confidence += 20;
    if (evidence.attackPatterns && evidence.attackPatterns.length > 0) confidence += 15;
    if (evidence.riskScore && evidence.riskScore > 80) confidence += 15;
    if (evidence.consecutiveFailures && evidence.consecutiveFailures > 10) confidence += 10;

    // Factores que reducen la confianza
    if (evidence.falsePositiveHistory) confidence -= 10;
    if (evidence.legitimateActivity) confidence -= 15;

    return Math.min(100, Math.max(10, confidence));
  }

  /**
   * Determina nivel de amenaza desde evidencia
   */
  private determineThreatLevelFromEvidence(evidence: any): 'low' | 'medium' | 'high' | 'critical' {
    if (!evidence) return 'medium';

    let score = 0;

    // Factores de severidad
    if (evidence.blockedCount > 10) score += 30;
    if (evidence.riskScore > 90) score += 25;
    if (evidence.attackPatterns?.includes('SQL_INJECTION')) score += 20;
    if (evidence.attackPatterns?.includes('COMMAND_INJECTION')) score += 20;
    if (evidence.consecutiveFailures > 20) score += 15;
    if (evidence.targetedEndpoints?.includes('/admin')) score += 15;

    if (score >= 80) return 'critical';
    if (score >= 60) return 'high';
    if (score >= 30) return 'medium';
    return 'low';
  }

  /**
   * Genera descripción desde evidencia
   */
  private generateDescriptionFromEvidence(evidence: any): string {
    if (!evidence) return 'Automated threat detection';

    const parts: string[] = [];

    if (evidence.blockedCount) {
      parts.push(`${evidence.blockedCount} blocked requests`);
    }

    if (evidence.attackPatterns?.length > 0) {
      parts.push(`Attack patterns: ${evidence.attackPatterns.join(', ')}`);
    }

    if (evidence.riskScore) {
      parts.push(`Risk score: ${evidence.riskScore}`);
    }

    return parts.length > 0 
      ? `Automated detection: ${parts.join('; ')}`
      : 'Automated threat detection';
  }

  /**
   * Extrae tags desde evidencia
   */
  private extractTagsFromEvidence(evidence: any): string[] {
    const tags: string[] = ['automated'];

    if (evidence.attackPatterns) {
      tags.push(...evidence.attackPatterns);
    }

    if (evidence.connectionType) {
      tags.push(evidence.connectionType);
    }

    if (evidence.isBot) {
      tags.push('bot');
    }

    return [...new Set(tags)]; // Remover duplicados
  }

  /**
   * Calcula fecha de expiración
   */
  private calculateExpirationDate(evidence: any): Date | null {
    // Por defecto, los indicadores expiran en 30 días
    const defaultExpirationDays = 30;
    
    let expirationDays = defaultExpirationDays;

    // Ajustar según la severidad de la evidencia
    if (evidence.riskScore > 90) {
      expirationDays = 90; // Indicadores críticos duran más
    } else if (evidence.riskScore < 30) {
      expirationDays = 7; // Indicadores de bajo riesgo expiran pronto
    }

    const expirationDate = new Date();
    expirationDate.setDate(expirationDate.getDate() + expirationDays);
    
    return expirationDate;
  }

  /**
   * Obtiene el nivel de amenaza más alto entre dos
   */
  private getHigherThreatLevel(
    level1: 'low' | 'medium' | 'high' | 'critical',
    level2: 'low' | 'medium' | 'high' | 'critical'
  ): 'low' | 'medium' | 'high' | 'critical' {
    const weights = { low: 1, medium: 2, high: 3, critical: 4 };
    return weights[level1] > weights[level2] ? level1 : level2;
  }

  // =============================================================================
  // 🎯 MÉTODOS ADICIONALES DE LA INTERFAZ EXTENDIDA
  // =============================================================================

  /**
   * Guarda un indicador de amenaza
   */
  async saveThreatIndicator(indicator: any): Promise<any> {
    try {
      const indicatorData = {
        id: indicator.id,
        type: indicator.type,
        value: indicator.value,
        confidence: indicator.confidence,
        source: indicator.source,
        threatLevel: indicator.threatLevel,
        description: indicator.description,
        tags: indicator.tags ? JSON.stringify(indicator.tags) : null,
        firstSeenAt: Math.floor(indicator.firstSeenAt.getTime()),
        lastSeenAt: Math.floor(indicator.lastSeenAt.getTime()),
        expiresAt: indicator.expiresAt ? Math.floor(indicator.expiresAt.getTime()) : null,
        isActive: indicator.isActive,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };

      await this.db.insert(threatIndicatorsTable).values(indicatorData);
      return indicator;
    } catch (error) {
      console.error('Error saving threat indicator:', error);
      throw new Error('Failed to save threat indicator');
    }
  }

  /**
   * Busca indicadores de amenaza por tipo
   */
  async findThreatIndicators(type: string, isActive = true): Promise<any[]> {
    try {
      const conditions = [sql`${threatIndicatorsTable.type} = ${type}`];
      if (isActive !== undefined) {
        conditions.push(eq(threatIndicatorsTable.isActive, isActive));
      }

      const results = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(and(...conditions))
        .orderBy(desc(threatIndicatorsTable.lastSeenAt));

      return results.map((row: any) => this.mapToThreatIndicator(row));
    } catch (error) {
      console.error('Error finding threat indicators:', error);
      return [];
    }
  }

  /**
   * Actualiza un indicador de amenaza
   */
  async updateThreatIndicator(id: string, updates: any): Promise<void> {
    try {
      const updateData: any = {
        updatedAt: Date.now(),
      };

      if (updates.confidence !== undefined) updateData.confidence = updates.confidence;
      if (updates.threatLevel !== undefined) updateData.threatLevel = updates.threatLevel;
      if (updates.lastSeenAt !== undefined) updateData.lastSeenAt = Math.floor(updates.lastSeenAt.getTime());
      if (updates.isActive !== undefined) updateData.isActive = updates.isActive;
      if (updates.tags !== undefined) updateData.tags = JSON.stringify(updates.tags);

      await this.db
        .update(threatIndicatorsTable)
        .set(updateData)
        .where(eq(threatIndicatorsTable.id, id));
    } catch (error) {
      console.error('Error updating threat indicator:', error);
      throw new Error('Failed to update threat indicator');
    }
  }

  /**
   * Busca indicadores expirados
   */
  async findExpiredIndicators(): Promise<any[]> {
    try {
      const now = new Date();
      
      const results = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            eq(threatIndicatorsTable.isActive, true),
            lt(threatIndicatorsTable.expiresAt, now)
          )
        )
        .orderBy(desc(threatIndicatorsTable.expiresAt));

      return results.map((row: any) => this.mapToThreatIndicator(row));
    } catch (error) {
      console.error('Error finding expired indicators:', error);
      return [];
    }
  }

  /**
   * Verifica reputación de dominio
   */
  async checkDomainReputation(domain: string): Promise<number> {
    try {
      const indicators = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            eq(threatIndicatorsTable.type, 'domain'),
            eq(threatIndicatorsTable.value, domain),
            eq(threatIndicatorsTable.isActive, true)
          )
        )
        .orderBy(desc(threatIndicatorsTable.confidence));

      if (indicators.length === 0) return 0;

      // Calcular score similar a checkReputationScore
      let totalScore = 0;
      let totalWeight = 0;

      for (const indicator of indicators) {
        const threatWeight = this.getThreatLevelWeight(indicator.threatLevel);
        const confidence = indicator.confidence;
        const weight = confidence * threatWeight;
        
        totalScore += (confidence * threatWeight);
        totalWeight += weight;
      }

      return totalWeight > 0 ? Math.round(totalScore / totalWeight) : 0;
    } catch (error) {
      console.error('Error checking domain reputation:', error);
      return 0;
    }
  }

  /**
   * Verifica reputación de hash
   */
  async checkHashReputation(hash: string): Promise<number> {
    try {
      const indicators = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            eq(threatIndicatorsTable.type, 'hash'),
            eq(threatIndicatorsTable.value, hash),
            eq(threatIndicatorsTable.isActive, true)
          )
        )
        .orderBy(desc(threatIndicatorsTable.confidence));

      if (indicators.length === 0) return 0;

      // Usar el indicador con mayor confianza
      const bestIndicator = indicators[0];
      const threatWeight = this.getThreatLevelWeight(bestIndicator.threatLevel);
      
      return Math.round((bestIndicator.confidence * threatWeight) / 100);
    } catch (error) {
      console.error('Error checking hash reputation:', error);
      return 0;
    }
  }

  /**
   * Verificación masiva de reputación
   */
  async bulkCheckReputation(values: string[], type: string): Promise<Array<{ value: string; score: number }>> {
    try {
      const results: Array<{ value: string; score: number }> = [];

      for (const value of values) {
        let score = 0;
        
        switch (type) {
          case 'ip':
            score = await this.checkReputationScore(value);
            break;
          case 'domain':
            score = await this.checkDomainReputation(value);
            break;
          case 'hash':
            score = await this.checkHashReputation(value);
            break;
          default:
            score = 0;
        }

        results.push({ value, score });
      }

      return results;
    } catch (error) {
      console.error('Error in bulk reputation check:', error);
      return values.map(value => ({ value, score: 0 }));
    }
  }

  /**
   * Busca indicadores relacionados
   */
  async findRelatedIndicators(value: string, type: string): Promise<any[]> {
    try {
      // Buscar indicadores del mismo tipo o relacionados
      const results = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            sql`${threatIndicatorsTable.type} = ${type}`,
            sql`${threatIndicatorsTable.value} LIKE '%${value}%'`,
            eq(threatIndicatorsTable.isActive, true)
          )
        )
        .orderBy(desc(threatIndicatorsTable.confidence))
        .limit(20);

      return results.map((row: any) => this.mapToThreatIndicator(row));
    } catch (error) {
      console.error('Error finding related indicators:', error);
      return [];
    }
  }

  /**
   * Obtiene historial de un indicador
   */
  async getIndicatorHistory(value: string, type: string): Promise<any[]> {
    try {
      const results = await this.db
        .select()
        .from(threatIndicatorsTable)
        .where(
          and(
            sql`${threatIndicatorsTable.type} = ${type}`,
            eq(threatIndicatorsTable.value, value)
          )
        )
        .orderBy(desc(threatIndicatorsTable.createdAt));

      return results.map((row: any) => this.mapToThreatIndicator(row));
    } catch (error) {
      console.error('Error getting indicator history:', error);
      return [];
    }
  }

  /**
   * Mapea un row de DB a ThreatIndicator
   */
  private mapToThreatIndicator(row: any): any {
    return {
      id: row.id,
      type: row.type,
      value: row.value,
      confidence: row.confidence,
      source: row.source,
      threatLevel: row.threatLevel,
      description: row.description,
      tags: row.tags ? JSON.parse(row.tags) : [],
      firstSeenAt: new Date(row.firstSeenAt),
      lastSeenAt: new Date(row.lastSeenAt),
      expiresAt: row.expiresAt ? new Date(row.expiresAt) : undefined,
      isActive: row.isActive,
    };
  }

  // =============================================================================
  // 🌐 MÉTODOS PARA EXTERNAL THREAT FEEDS (IExternalThreatFeedRepository)
  // =============================================================================

  /**
   * Guarda un feed externo de amenazas
   */
  async save(feed: any): Promise<any> {
    return this.saveExternalFeed(feed);
  }

  /**
   * Busca un feed por ID
   */
  async findById(id: string): Promise<any | null> {
    return this.findExternalFeedById(id);
  }

  /**
   * Busca feeds por estado
   */
  async findByStatus(status: string): Promise<any[]> {
    return this.findExternalFeedsByStatus(status);
  }

  /**
   * Busca feeds por tipo
   */
  async findByFeedType(feedType: string): Promise<any[]> {
    return this.findExternalFeedsByType(feedType);
  }

  /**
   * Actualiza la última actualización del feed
   */
  async updateLastUpdate(feedId: string, timestamp: Date, success: boolean): Promise<void> {
    return this.updateExternalFeedLastUpdate(feedId, timestamp, success);
  }

  /**
   * Busca feeds que necesitan actualización
   */
  async findDueForUpdate(): Promise<any[]> {
    return this.findExternalFeedsDueForUpdate();
  }

  /**
   * Incrementa el contador de registros del feed
   */
  async incrementRecordCount(feedId: string, count: number): Promise<void> {
    return this.incrementExternalFeedRecordCount(feedId, count);
  }

  /**
   * Establece un error en el feed
   */
  async setError(feedId: string, errorMessage: string): Promise<void> {
    return this.setExternalFeedError(feedId, errorMessage);
  }

  /**
   * Guarda un feed externo de amenazas
   */
  async saveExternalFeed(feed: any): Promise<any> {
    try {
      const feedData = {
        id: feed.id,
        feedName: feed.feedName,
        feedType: feed.feedType,
        feedUrl: feed.feedUrl || null,
        apiKey: feed.apiKey || null,
        updateFrequency: feed.updateFrequency,
        lastUpdateAt: feed.lastUpdateAt ? Math.floor(feed.lastUpdateAt.getTime()) : null,
        lastSuccessAt: feed.lastSuccessAt ? Math.floor(feed.lastSuccessAt.getTime()) : null,
        status: feed.status,
        errorMessage: feed.errorMessage || null,
        recordCount: feed.recordCount,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };

      await this.db.insert(externalThreatFeedsTable).values(feedData);
      return feed;
    } catch (error) {
      console.error('Error saving external threat feed:', error);
      throw new Error('Failed to save external threat feed');
    }
  }

  /**
   * Busca un feed por ID
   */
  async findExternalFeedById(id: string): Promise<any | null> {
    try {
      const results = await this.db
        .select()
        .from(externalThreatFeedsTable)
        .where(eq(externalThreatFeedsTable.id, id))
        .limit(1);

      return results.length > 0 ? this.mapToExternalFeed(results[0]) : null;
    } catch (error) {
      console.error('Error finding external feed by ID:', error);
      return null;
    }
  }

  /**
   * Busca feeds por estado
   */
  async findExternalFeedsByStatus(status: string): Promise<any[]> {
    try {
      const results = await this.db
        .select()
        .from(externalThreatFeedsTable)
        .where(sql`${externalThreatFeedsTable.status} = ${status}`)
        .orderBy(desc(externalThreatFeedsTable.lastUpdateAt));

      return results.map((row: any) => this.mapToExternalFeed(row));
    } catch (error) {
      console.error('Error finding external feeds by status:', error);
      return [];
    }
  }

  /**
   * Busca feeds por tipo
   */
  async findExternalFeedsByType(feedType: string): Promise<any[]> {
    try {
      const results = await this.db
        .select()
        .from(externalThreatFeedsTable)
        .where(sql`${externalThreatFeedsTable.feedType} = ${feedType}`)
        .orderBy(desc(externalThreatFeedsTable.createdAt));

      return results.map((row: any) => this.mapToExternalFeed(row));
    } catch (error) {
      console.error('Error finding external feeds by type:', error);
      return [];
    }
  }

  /**
   * Actualiza la última actualización del feed
   */
  async updateExternalFeedLastUpdate(feedId: string, timestamp: Date, success: boolean): Promise<void> {
    try {
      const updateData: any = {
        lastUpdateAt: Math.floor(timestamp.getTime()),
        updatedAt: Date.now(),
      };

      if (success) {
        updateData.lastSuccessAt = Math.floor(timestamp.getTime());
        updateData.status = 'active';
        updateData.errorMessage = null;
      } else {
        updateData.status = 'error';
      }

      await this.db
        .update(externalThreatFeedsTable)
        .set(updateData)
        .where(eq(externalThreatFeedsTable.id, feedId));
    } catch (error) {
      console.error('Error updating external feed last update:', error);
      throw new Error('Failed to update external feed');
    }
  }

  /**
   * Busca feeds que necesitan actualización
   */
  async findExternalFeedsDueForUpdate(): Promise<any[]> {
    try {
      const now = Date.now();

      const results = await this.db
        .select()
        .from(externalThreatFeedsTable)
        .where(
          and(
            sql`${externalThreatFeedsTable.status} = 'active'`,
            sql`(
              ${externalThreatFeedsTable.lastUpdateAt} IS NULL OR 
              ${externalThreatFeedsTable.lastUpdateAt} < ${now} - (${externalThreatFeedsTable.updateFrequency} * 1000)
            )`
          )
        )
        .orderBy(externalThreatFeedsTable.lastUpdateAt);

      return results.map((row: any) => this.mapToExternalFeed(row));
    } catch (error) {
      console.error('Error finding feeds due for update:', error);
      return [];
    }
  }

  /**
   * Incrementa el contador de registros del feed
   */
  async incrementExternalFeedRecordCount(feedId: string, count: number): Promise<void> {
    try {
      await this.db
        .update(externalThreatFeedsTable)
        .set({
          recordCount: sql`${externalThreatFeedsTable.recordCount} + ${count}`,
          updatedAt: Date.now(),
        })
        .where(eq(externalThreatFeedsTable.id, feedId));
    } catch (error) {
      console.error('Error incrementing external feed record count:', error);
      throw new Error('Failed to increment record count');
    }
  }

  /**
   * Establece un error en el feed
   */
  async setExternalFeedError(feedId: string, errorMessage: string): Promise<void> {
    try {
      await this.db
        .update(externalThreatFeedsTable)
        .set({
          status: 'error',
          errorMessage: errorMessage,
          lastUpdateAt: Date.now(),
          updatedAt: Date.now(),
        })
        .where(eq(externalThreatFeedsTable.id, feedId));
    } catch (error) {
      console.error('Error setting external feed error:', error);
      throw new Error('Failed to set feed error');
    }
  }

  /**
   * Mapea un row de DB a ExternalThreatFeed
   */
  private mapToExternalFeed(row: any): any {
    return {
      id: row.id,
      feedName: row.feedName,
      feedType: row.feedType,
      feedUrl: row.feedUrl,
      apiKey: row.apiKey,
      updateFrequency: row.updateFrequency,
      lastUpdateAt: row.lastUpdateAt ? new Date(row.lastUpdateAt) : undefined,
      lastSuccessAt: row.lastSuccessAt ? new Date(row.lastSuccessAt) : undefined,
      status: row.status,
      errorMessage: row.errorMessage,
      recordCount: row.recordCount,
    };
  }
}
