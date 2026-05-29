/**
 * 🔐 D1 TOKEN REPOSITORY
 * Implementación del repositorio de tokens compatible con Cloudflare D1 y BetterSQLite3 (Drizzle)
 */

import { eq, sql, and } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import { tokensTable } from '@/db/Drizzle.sqlite.schema';
import { ITokenRepository } from '@/modules/auth/domain/interfaces/token.repository';
import { TokenEntity } from '@/modules/auth/domain/entities/token.entities';
import type { TokenType } from '@/modules/auth/domain/types/auth.types';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { TokenValue } from '@/modules/auth/domain/value-objects/auth.value-objects';

export class D1TokenRepository implements ITokenRepository {
  constructor(private readonly db: DrizzleD1Database) {}

  async saveToken(token: TokenEntity<TokenType>): Promise<void> {
    const snap = token.toSnapshot();
    await this.db.insert(tokensTable).values({
      id: snap.id.value,
      userId: snap.userId.value,
      token: snap.token.value,
      type: snap.type,
      expiresAt: snap.expiresAt,
      deviceInfo: snap.deviceInfo,
      userAgent: snap.userAgent,
      ipAddress: snap.ipAddress,
      createdAt: snap.createdAt,
      revoked: snap.revoked,
      revokedAt: snap.revokedAt ?? null,
      lastUsedAt: snap.lastUsedAt ?? null,
    });
  }

  async findTokenByValue(token: string): Promise<TokenEntity<TokenType> | null> {
    const result = await this.db
      .select()
      .from(tokensTable)
      .where(eq(tokensTable.token, token))
      .limit(1);
    if (!result.length) return null;
    const row = result[0];
    return TokenEntity.fromSnapshot({
      ...row,
      id: new IdValue(row.id),
      userId: new IdValue(row.userId),
      token: new TokenValue(row.token),
      type: row.type as TokenType,
      expiresAt: new Date(row.expiresAt),
      createdAt: new Date(row.createdAt),
      revokedAt: row.revokedAt ? new Date(row.revokedAt) : undefined,
      lastUsedAt: row.lastUsedAt ? new Date(row.lastUsedAt) : undefined,
      deviceInfo: row.deviceInfo ?? 'unknown',
      userAgent: row.userAgent ?? 'unknown',
      ipAddress: row.ipAddress ?? 'unknown',
    });
  }

  async deleteToken(token: string): Promise<void> {
    await this.db.delete(tokensTable).where(eq(tokensTable.token, token));
  }

  async markTokenAsUsed(token: string): Promise<void> {
    await this.db
      .update(tokensTable)
      .set({ lastUsedAt: new Date() })
      .where(eq(tokensTable.token, token));
  }

  async revokeToken(token: string): Promise<void> {
    await this.db
      .update(tokensTable)
      .set({ revoked: true, revokedAt: new Date() })
      .where(eq(tokensTable.token, token));
  }

  async revokeTokensByUserAndType(userId: string, type?: string): Promise<void> {
    const whereClause = type
      ? and(eq(tokensTable.userId, userId), eq(tokensTable.type, type))
      : eq(tokensTable.userId, userId);
    await this.db
      .update(tokensTable)
      .set({ revoked: true, revokedAt: new Date() })
      .where(whereClause);
  }

  async deleteExpiredTokens(type?: string): Promise<void> {
    const now = new Date();
    const whereClause = type
      ? and(eq(tokensTable.type, type), sql`${tokensTable.expiresAt} < ${now}`)
      : sql`${tokensTable.expiresAt} < ${now}`;
    await this.db.delete(tokensTable).where(whereClause);
  }
}
