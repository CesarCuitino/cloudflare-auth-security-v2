/**
 * 🛡️ SECURITY MODULE - DRIZZLE BLOCKED IP REPOSITORY
 * Implementación del repositorio de IPs bloqueadas usando Drizzle ORM
 */

import { eq, and, gt, lt, desc, sql, gte } from 'drizzle-orm';
import type { IBlockedIPRepository } from '../../domain/interfaces/repository.interfaces';
import type { ThreatLevel } from '../../domain/types';
import type { BlockedIPSnapshot } from '../../domain/entities';
import { 
  blockedIpsTable,
  blockedIpInsertSchema 
} from '@/db/Drizzle.sqlite.schema';

export class DrizzleBlockedIPRepository implements IBlockedIPRepository {
  
  constructor(private db: any) {}

  /**
   * Guarda una IP bloqueada
   */
  async save(blockedIp: BlockedIPSnapshot): Promise<BlockedIPSnapshot> {
    try {
      const validatedData = blockedIpInsertSchema.parse({
        id: blockedIp.id,
        ipAddress: blockedIp.ipAddress,
        reason: blockedIp.reason,
        threatLevel: blockedIp.threatLevel,
        blockCount: blockedIp.blockCount,
        firstBlockedAt: blockedIp.firstBlockedAt ? Math.floor(blockedIp.firstBlockedAt.getTime()) : null,
        lastBlockedAt: blockedIp.lastBlockedAt ? Math.floor(blockedIp.lastBlockedAt.getTime()) : null,
        expiresAt: blockedIp.expiresAt ? Math.floor(blockedIp.expiresAt.getTime()) : null,
        isPermanent: blockedIp.isPermanent,
        whitelistRequested: blockedIp.whitelistRequested,
        createdAt: blockedIp.createdAt ? Math.floor(blockedIp.createdAt.getTime()) : Date.now(),
        updatedAt: blockedIp.updatedAt ? Math.floor(blockedIp.updatedAt.getTime()) : Date.now(),
      });

      await this.db.insert(blockedIpsTable).values(validatedData);
      
      return blockedIp;
    } catch (error) {
      console.error('Error saving blocked IP:', error);
      throw new Error(`Failed to save blocked IP: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Busca una IP bloqueada por dirección
   */
  async findByIpAddress(ipAddress: string): Promise<BlockedIPSnapshot | null> {
    try {
      const result = await this.db
        .select()
        .from(blockedIpsTable)
        .where(eq(blockedIpsTable.ipAddress, ipAddress))
        .limit(1);

      if (result.length === 0) return null;

      return this.mapToBlockedIPSnapshot(result[0]);
    } catch (error) {
      console.error('Error finding blocked IP:', error);
      return null;
    }
  }

  /**
   * Busca todos los bloqueos activos
   */
  async findActiveBlocks(): Promise<BlockedIPSnapshot[]> {
    try {
      const now = new Date();
      const results = await this.db
        .select()
        .from(blockedIpsTable)
        .where(
          and(
            eq(blockedIpsTable.isPermanent, true),
            // O no es permanente pero no ha expirado
            sql`(${blockedIpsTable.isPermanent} = true OR ${blockedIpsTable.expiresAt} > ${now.getTime()})`
          )
        )
        .orderBy(desc(blockedIpsTable.lastBlockedAt));

      return results.map((row: any) => this.mapToBlockedIPSnapshot(row));
    } catch (error) {
      console.error('Error finding active blocks:', error);
      return [];
    }
  }

  /**
   * Busca bloqueos expirados
   */
  async findExpiredBlocks(): Promise<BlockedIPSnapshot[]> {
    try {
      const now = new Date();
      const results = await this.db
        .select()
        .from(blockedIpsTable)
        .where(
          and(
            eq(blockedIpsTable.isPermanent, false),
            lt(blockedIpsTable.expiresAt, now)
          )
        )
        .orderBy(desc(blockedIpsTable.expiresAt));

      return results.map((row: any) => this.mapToBlockedIPSnapshot(row));
    } catch (error) {
      console.error('Error finding expired blocks:', error);
      return [];
    }
  }

  /**
   * Actualiza el contador de bloqueos para una IP
   */
  async updateBlockCount(ipAddress: string): Promise<void> {
    try {
      await this.db
        .update(blockedIpsTable)
        .set({
          blockCount: sql`${blockedIpsTable.blockCount} + 1`,
          lastBlockedAt: Date.now(),
          updatedAt: Date.now(),
        })
        .where(eq(blockedIpsTable.ipAddress, ipAddress));
    } catch (error) {
      console.error('Error updating block count:', error);
      throw new Error(`Failed to update block count: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Elimina bloqueos expirados
   */
  async removeExpiredBlocks(): Promise<number> {
    try {
      const now = new Date();
      const result = await this.db
        .delete(blockedIpsTable)
        .where(
          and(
            eq(blockedIpsTable.isPermanent, false),
            lt(blockedIpsTable.expiresAt, now)
          )
        );

      return result.changes || 0;
    } catch (error) {
      console.error('Error removing expired blocks:', error);
      return 0;
    }
  }

  /**
   * Agrega una IP a la whitelist (elimina el bloqueo)
   */
  async whitelist(ipAddress: string): Promise<void> {
    try {
      await this.db
        .delete(blockedIpsTable)
        .where(eq(blockedIpsTable.ipAddress, ipAddress));
    } catch (error) {
      console.error('Error whitelisting IP:', error);
      throw new Error(`Failed to whitelist IP: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Busca IPs bloqueadas por nivel de amenaza
   */
  async findByThreatLevel(threatLevel: ThreatLevel): Promise<BlockedIPSnapshot[]> {
    try {
      const results = await this.db
        .select()
        .from(blockedIpsTable)
        .where(eq(blockedIpsTable.threatLevel, threatLevel))
        .orderBy(desc(blockedIpsTable.lastBlockedAt));

      return results.map((row: any) => this.mapToBlockedIPSnapshot(row));
    } catch (error) {
      console.error('Error finding blocks by threat level:', error);
      return [];
    }
  }

  /**
   * Busca bloqueos recientes (últimas X horas)
   */
  async findRecentBlocks(hours: number): Promise<BlockedIPSnapshot[]> {
    try {
      const cutoffTime = new Date(Date.now() - (hours * 60 * 60 * 1000));
      
      const results = await this.db
        .select()
        .from(blockedIpsTable)
        .where(gt(blockedIpsTable.lastBlockedAt, cutoffTime))
        .orderBy(desc(blockedIpsTable.lastBlockedAt));

      return results.map((row: any) => this.mapToBlockedIPSnapshot(row));
    } catch (error) {
      console.error('Error finding recent blocks:', error);
      return [];
    }
  }

  /**
   * Obtiene estadísticas de bloqueos
   */
  async getBlockStatistics(): Promise<{ total: number; permanent: number; temporary: number }> {
    try {
      const [totalResult] = await this.db
        .select({ count: sql<number>`count(*)` })
        .from(blockedIpsTable);

      const [permanentResult] = await this.db
        .select({ count: sql<number>`count(*)` })
        .from(blockedIpsTable)
        .where(eq(blockedIpsTable.isPermanent, true));

      const total = totalResult?.count || 0;
      const permanent = permanentResult?.count || 0;
      const temporary = total - permanent;

      return { total, permanent, temporary };
    } catch (error) {
      console.error('Error getting block statistics:', error);
      return { total: 0, permanent: 0, temporary: 0 };
    }
  }

  /**
   * Mapea el resultado de la base de datos a la entidad BlockedIPSnapshot
   */
  private mapToBlockedIPSnapshot(row: any): BlockedIPSnapshot {
    return {
      id: row.id,
      ipAddress: row.ipAddress,
      reason: row.reason,
      threatLevel: row.threatLevel,
      blockCount: row.blockCount,
      firstBlockedAt: row.firstBlockedAt ? new Date(row.firstBlockedAt) : new Date(),
      lastBlockedAt: row.lastBlockedAt ? new Date(row.lastBlockedAt) : new Date(),
      expiresAt: row.expiresAt ? new Date(row.expiresAt) : undefined,
      isPermanent: row.isPermanent,
      whitelistRequested: row.whitelistRequested,
      createdAt: row.createdAt ? new Date(row.createdAt) : new Date(),
      updatedAt: row.updatedAt ? new Date(row.updatedAt) : new Date(),
    };
  }
}
