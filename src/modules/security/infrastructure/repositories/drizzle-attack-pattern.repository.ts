/**
 * 🛡️ SECURITY MODULE - DRIZZLE ATTACK PATTERN REPOSITORY
 * Implementación del repositorio de patrones de ataque usando Drizzle ORM
 */

import { eq, and, gt, lt, desc, sql } from 'drizzle-orm';
import type { IAttackPatternRepository } from '../../domain/interfaces/repository.interfaces';
import type { AttackPatternSnapshot } from '../../domain/entities';
import type { ThreatLevel } from '../../domain/types';
import { 
  attackPatternsTable,
  attackPatternInsertSchema 
} from '@/db/Drizzle.sqlite.schema';

export class DrizzleAttackPatternRepository implements IAttackPatternRepository {
  
  constructor(private db: any) {}

  /**
   * Guarda un patrón de ataque
   */
  async save(pattern: AttackPatternSnapshot): Promise<AttackPatternSnapshot> {
    try {
      // Validar datos usando el schema de Drizzle
      const validatedPattern = attackPatternInsertSchema.parse({
        id: pattern.id,
        patternName: pattern.patternName,
        patternType: pattern.patternType,
        sourceIpCount: pattern.sourceIpCount,
        sourceIpsHash: pattern.sourceIpsHash,
        targetEndpoints: JSON.stringify(pattern.targetEndpoints),
        attackDuration: pattern.attackDuration,
        requestCount: pattern.requestCount,
        successRate: Math.round(pattern.successRate * 100), // Convertir a entero
        averageRequestSize: pattern.averageRequestSize,
        peakRequestsPerMinute: pattern.peakRequestsPerMinute,
        uniqueUserAgents: pattern.uniqueUserAgents,
        geoDistribution: pattern.geoDistribution,
        mitigationApplied: pattern.mitigationApplied,
        status: pattern.status,
        severity: pattern.severity,
        firstDetectedAt: pattern.firstDetectedAt || new Date(),
        lastDetectedAt: pattern.lastDetectedAt || new Date(),
        createdAt: pattern.createdAt || new Date(),
        updatedAt: pattern.updatedAt || new Date(),
      });

      await this.db
        .insert(attackPatternsTable)
        .values(validatedPattern)
        .onConflictDoUpdate({
          target: attackPatternsTable.id,
          set: {
            ...validatedPattern,
            updatedAt: new Date(),
          },
        });

      return pattern;
    } catch (error) {
      console.error('Error saving attack pattern:', error);
      throw new Error('Failed to save attack pattern');
    }
  }

  /**
   * Busca un patrón por ID
   */
  async findById(id: string): Promise<AttackPatternSnapshot | null> {
    try {
      const result = await this.db
        .select()
        .from(attackPatternsTable)
        .where(eq(attackPatternsTable.id, id))
        .limit(1);

      if (result.length === 0) return null;

      return this.mapToAttackPatternSnapshot(result[0]);
    } catch (error) {
      console.error('Error finding attack pattern by ID:', error);
      return null;
    }
  }

  /**
   * Busca patrones activos
   */
  async findActivePatterns(): Promise<AttackPatternSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(attackPatternsTable)
        .where(eq(attackPatternsTable.status, 'active'))
        .orderBy(desc(attackPatternsTable.lastDetectedAt));

      return results.map((row: any) => this.mapToAttackPatternSnapshot(row));
    } catch (error) {
      console.error('Error finding active attack patterns:', error);
      return [];
    }
  }

  /**
   * Busca patrones por rango de tiempo
   */
  async findByTimeRange(startDate: Date, endDate: Date): Promise<AttackPatternSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(attackPatternsTable)
        .where(
          and(
            gt(attackPatternsTable.firstDetectedAt, startDate),
            lt(attackPatternsTable.lastDetectedAt, endDate)
          )
        )
        .orderBy(desc(attackPatternsTable.lastDetectedAt));

      return results.map((row: any) => this.mapToAttackPatternSnapshot(row));
    } catch (error) {
      console.error('Error finding attack patterns by time range:', error);
      return [];
    }
  }

  /**
   * Actualiza el estado de un patrón
   */
  async updateStatus(patternId: string, status: AttackPatternSnapshot['status']): Promise<void> {
    try {
      await this.db
        .update(attackPatternsTable)
        .set({ 
          status,
          updatedAt: new Date()
        })
        .where(eq(attackPatternsTable.id, patternId));
    } catch (error) {
      console.error('Error updating attack pattern status:', error);
      throw new Error('Failed to update attack pattern status');
    }
  }

  /**
   * Busca patrones por severidad
   */
  async findBySeverity(severity: ThreatLevel): Promise<AttackPatternSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(attackPatternsTable)
        .where(eq(attackPatternsTable.severity, severity))
        .orderBy(desc(attackPatternsTable.lastDetectedAt));

      return results.map((row: any) => this.mapToAttackPatternSnapshot(row));
    } catch (error) {
      console.error('Error finding patterns by severity:', error);
      return [];
    }
  }

  /**
   * Busca patrones por tipo (usando any para evitar restricciones de tipo estrictas)
   */
  async findByPatternType(patternType: string): Promise<AttackPatternSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(attackPatternsTable)
        .where(sql`${attackPatternsTable.patternType} = ${patternType}`)
        .orderBy(desc(attackPatternsTable.lastDetectedAt));

      return results.map((row: any) => this.mapToAttackPatternSnapshot(row));
    } catch (error) {
      console.error('Error finding patterns by type:', error);
      return [];
    }
  }

  /**
   * Busca patrones que están escalando (aumentando en actividad)
   */
  async findEscalatingPatterns(): Promise<AttackPatternSnapshot[]> {
    try {
      const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
      
      const results = await this.db
        .select()
        .from(attackPatternsTable)
        .where(
          and(
            eq(attackPatternsTable.status, 'active'),
            gt(attackPatternsTable.lastDetectedAt, oneHourAgo),
            gt(attackPatternsTable.peakRequestsPerMinute, 50) // Consideramos escalación si hay picos altos
          )
        )
        .orderBy(desc(attackPatternsTable.peakRequestsPerMinute));

      return results.map((row: any) => this.mapToAttackPatternSnapshot(row));
    } catch (error) {
      console.error('Error finding escalating patterns:', error);
      return [];
    }
  }

  /**
   * Mapea un row de base de datos a AttackPatternSnapshot
   */
  private mapToAttackPatternSnapshot(row: any): AttackPatternSnapshot {
    return {
      id: row.id,
      patternName: row.patternName,
      patternType: row.patternType,
      sourceIpCount: row.sourceIpCount,
      sourceIpsHash: row.sourceIpsHash,
      targetEndpoints: JSON.parse(row.targetEndpoints),
      attackDuration: row.attackDuration,
      requestCount: row.requestCount,
      successRate: row.successRate / 100, // Convertir de entero a decimal
      averageRequestSize: row.averageRequestSize,
      peakRequestsPerMinute: row.peakRequestsPerMinute,
      uniqueUserAgents: row.uniqueUserAgents,
      geoDistribution: row.geoDistribution,
      mitigationApplied: row.mitigationApplied,
      status: row.status,
      severity: row.severity,
      firstDetectedAt: new Date(row.firstDetectedAt),
      lastDetectedAt: new Date(row.lastDetectedAt),
      createdAt: new Date(row.createdAt),
      updatedAt: new Date(row.updatedAt),
    };
  }
}
