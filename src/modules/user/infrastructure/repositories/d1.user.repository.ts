/**
 * 🔐 D1 USER REPOSITORY
 * Implementación del repositorio de usuarios con Cloudflare D1 y Drizzle
 */

import { eq, and, desc, asc, SQL, sql } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import type { BetterSQLite3Database } from 'drizzle-orm/better-sqlite3';
import { usersTable } from '@/db/Drizzle.sqlite.schema';
import {
  IUserRepository,
  PaginatedResult,
  ReadUsersQuery,
} from '@/modules/user/domain/interfaces/user.repository.interfaces';
import { ILogger } from '../../application/interfaces/user.services.interfaces';
import { USER_STATUS, USER_ROLE } from '@/modules/user/domain/constants/user.constants';
import { IdValue } from '@/shared/domain/shared.value-objects';
import { EmailValue } from '@/shared/domain/shared.value-objects';
import { UserSnapshot } from '@/modules/user/domain/entities/user.entities';
import { ERROR_CODES } from '@/shared/domain/error-codes';
import { DomainError } from '@/shared/domain/shared.domain-error';

//export type D1OrBetterSqlite = DrizzleD1Database | BetterSQLite3Database;

function isBetterSqlite(db: unknown): db is BetterSQLite3Database {
  return !!(db as any)?.session?.db?.prepare;
}

export class D1UserRepository implements IUserRepository {
  constructor(
    private readonly db: DrizzleD1Database,
    private readonly logger: ILogger,
  ) {}

  async create(user: UserSnapshot): Promise<void> {
    try {
      await this.db.insert(usersTable).values({
        id: user.id,
        email: user.email,
        passwordHash: user.passwordHash,
        status: user.status,
        role: user.role,
        emailVerifiedAt: user.emailVerifiedAt ? new Date(user.emailVerifiedAt) : null,
        failedLoginAttempts: user.failedLoginAttempts,
        lockedUntil: user.lockedUntil ? new Date(user.lockedUntil) : null,
        passwordChangedAt: user.passwordChangedAt ? new Date(user.passwordChangedAt) : null,
        createdAt: new Date(user.createdAt),
        updatedAt: user.updatedAt ? new Date(user.updatedAt) : null,
      });

      this.logger.debug('User saved successfully', { id: user.id });
    } catch (error) {
      this.logger.error('Error saving user', error as Error, { id: user.id });
      throw error;
    }
  }

  async read(query: ReadUsersQuery): Promise<PaginatedResult<UserSnapshot>> {
    try {
      const {
        search,
        filters = {},
        page = 1,
        limit = 20,
        sortBy = 'createdAt',
        sortOrder = 'desc',
        select,
      } = query;

      // Validación de entrada
      if (page < 1 || limit < 1 || limit > 100) {
        throw DomainError.create(ERROR_CODES.INVALID_REQUEST, {
          reason: 'Parámetros de paginación inválidos',
          page,
          limit,
        });
      }

      // Construir condiciones de filtro
      const conditions: SQL[] = [];
      if (filters.status && Object.values(USER_STATUS).includes(filters.status)) {
        conditions.push(eq(usersTable.status, filters.status));
      }
      if (filters.creationDateRange) {
        if (filters.creationDateRange.start) {
          conditions.push(
            sql`${usersTable.createdAt} >= ${new Date(filters.creationDateRange.start)}`,
          );
        }
        if (filters.creationDateRange.end) {
          conditions.push(
            sql`${usersTable.createdAt} <= ${new Date(filters.creationDateRange.end)}`,
          );
        }
      }
      if (search && search.trim()) {
        const sanitizedSearch = search.replace(/[%_]/g, '\\$&');
        conditions.push(sql`${usersTable.email} LIKE ${`%${sanitizedSearch}%`}`);
      }

      const whereCondition = conditions.length > 0 ? and(...conditions) : undefined;

      // Validar campo de ordenamiento
      const allowedSortFields = ['email', 'status', 'role', 'updatedAt', 'createdAt'] as const;
      const safeSortBy = allowedSortFields.includes(sortBy as any) ? sortBy : 'createdAt';

      const orderDirection = sortOrder === 'asc' ? asc : desc;
      let orderField;
      switch (safeSortBy) {
        case 'email':
          orderField = usersTable.email;
          break;
        case 'status':
          orderField = usersTable.status;
          break;
        case 'role':
          orderField = usersTable.role;
          break;
        case 'updatedAt':
          orderField = usersTable.updatedAt;
          break;
        case 'createdAt':
        default:
          orderField = usersTable.createdAt;
          break;
      }

      // Paginación
      const offset = (page - 1) * limit;

      // Conteo total
      let total = 0;
      if (isBetterSqlite(this.db)) {
        const countQuery = whereCondition
          ? (this.db as BetterSQLite3Database)
              .select({ count: sql<number>`count(*)` })
              .from(usersTable)
              .where(whereCondition)
          : (this.db as BetterSQLite3Database)
              .select({ count: sql<number>`count(*)` })
              .from(usersTable);

        const countResult = countQuery.get();
        total = countResult?.count ?? 0;
      } else {
        const countQuery = whereCondition
          ? sql`SELECT count(*) as count FROM users WHERE ${whereCondition}`
          : sql`SELECT count(*) as count FROM users`;

        const resultCount = (await (this.db as DrizzleD1Database).all(countQuery)) as {
          count: number;
        }[];
        total = resultCount?.[0]?.count ?? 0;
      }

      // 🔑 SOLUCIÓN: Usar select() sin spread para evitar problemas de tipado
      // En lugar de select dinámico, siempre seleccionar todos los campos y filtrar después
      let rawResult: any[];

      if (isBetterSqlite(this.db)) {
        const baseQuery = (this.db as BetterSQLite3Database)
          .select() // Seleccionar todos los campos
          .from(usersTable)
          .orderBy(orderDirection(orderField))
          .limit(limit)
          .offset(offset);

        rawResult = whereCondition ? baseQuery.where(whereCondition).all() : baseQuery.all();
      } else {
        const baseQuery = (this.db as DrizzleD1Database)
          .select() // Seleccionar todos los campos
          .from(usersTable)
          .orderBy(orderDirection(orderField))
          .limit(limit)
          .offset(offset);

        rawResult = whereCondition ? await baseQuery.where(whereCondition) : await baseQuery;
      }

      // Mapear y filtrar resultados según los campos solicitados
      const allowedFields = [
        'id',
        'email',
        'passwordHash',
        'role',
        'status',
        'emailVerifiedAt',
        'lockedUntil',
        'failedLoginAttempts',
        'passwordChangedAt',
        'createdAt',
        'updatedAt',
      ] as const;

      const fieldsToInclude =
        select && Array.isArray(select)
          ? select.filter((field): field is (typeof allowedFields)[number] =>
              allowedFields.includes(field as any),
            )
          : allowedFields;

      // Transformar y validar datos con seguridad de tipos
      const users: UserSnapshot[] = rawResult.map((userData) => {
        // Validación de datos críticos
        if (!userData.id || !userData.email || !userData.createdAt) {
          throw DomainError.create(ERROR_CODES.INVALID_REQUEST, {
            reason: 'Datos de usuario incompletos en la base de datos',
            userData,
          });
        }

        // Construir UserSnapshot completo
        const fullUser: UserSnapshot = {
          id: userData.id,
          email: userData.email,
          passwordHash: userData.passwordHash ?? '',
          role: userData.role ?? USER_ROLE.GUEST,
          status: userData.status ?? USER_STATUS.PENDING,
          emailVerifiedAt: userData.emailVerifiedAt?.toISOString() ?? null,
          lockedUntil: userData.lockedUntil?.toISOString() ?? null,
          failedLoginAttempts: userData.failedLoginAttempts ?? 0,
          passwordChangedAt: userData.passwordChangedAt?.toISOString() ?? null,
          createdAt: userData.createdAt.toISOString(),
          updatedAt: userData.updatedAt?.toISOString() ?? null,
        };

        // Si se especificaron campos específicos, filtrar
        if (select && Array.isArray(select)) {
          const filteredUser: Partial<UserSnapshot> = {};
          fieldsToInclude.forEach((field) => {
            (filteredUser as any)[field] = fullUser[field];
          });

          // Asegurar que siempre se incluyan campos críticos para la integridad
          filteredUser.id = fullUser.id;
          filteredUser.email = fullUser.email;
          filteredUser.createdAt = fullUser.createdAt;

          return filteredUser as UserSnapshot;
        }

        return fullUser;
      });

      const totalPages = Math.ceil(total / limit);

      return {
        data: users,
        pagination: {
          total,
          page,
          limit,
          totalPages,
        },
      };
    } catch (error) {
      this.logger.error('Error reading users', error as Error, { ...query });
      throw error;
    }
  }

  async update(user: UserSnapshot): Promise<void> {
    try {
      await this.db
        .update(usersTable)
        .set({
          email: user.email,
          passwordHash: user.passwordHash,
          status: user.status,
          role: user.role,
          emailVerifiedAt: user.emailVerifiedAt ? new Date(user.emailVerifiedAt) : null,
          failedLoginAttempts: user.failedLoginAttempts,
          lockedUntil: user.lockedUntil ? new Date(user.lockedUntil) : null,
          passwordChangedAt: user.passwordChangedAt ? new Date(user.passwordChangedAt) : null,
          updatedAt: user.updatedAt ? new Date(user.updatedAt) : new Date(),
        })
        .where(eq(usersTable.id, user.id));

      this.logger.debug('User updated successfully', { id: user.id });
    } catch (error) {
      this.logger.error('Error updating user', error as Error, { id: user.id });
      throw error;
    }
  }

  async delete(id: IdValue): Promise<void> {
    try {
      await this.db.delete(usersTable).where(eq(usersTable.id, id.value));

      this.logger.debug('User deleted successfully', { id: id.value });
    } catch (error) {
      this.logger.error('Error deleting user', error as Error, { id: id.value });
      throw error;
    }
  }

  async findUserById(id: IdValue): Promise<UserSnapshot | null> {
    try {
      const result = await this.db
        .select()
        .from(usersTable)
        .where(eq(usersTable.id, id.value))
        .limit(1);

      if (result.length === 0) {
        return null;
      }

      const userData = result[0];
      // Mapear los datos directamente a UserSnapshot
      return userData;
    } catch (error) {
      this.logger.error('Error finding user by ID', error as Error, { id: id.value });
      throw error;
    }
  }

  async findUserByEmail(email: EmailValue): Promise<UserSnapshot | null> {
    try {
      const result = await this.db
        .select()
        .from(usersTable)
        .where(eq(usersTable.email, email.value))
        .limit(1);

      if (result.length === 0) {
        return null;
      }

      const userData = result[0];
      // Mapear los datos directamente a UserSnapshot
      return userData;
    } catch (error) {
      this.logger.error('Error finding user by email', error as Error, { email: email.value });
      throw error;
    }
  }

  async existsByEmail(email: EmailValue): Promise<boolean> {
    try {
      let count = 0;
      if (isBetterSqlite(this.db)) {
        // Usar la API de Drizzle consistentemente
        const result = (this.db as BetterSQLite3Database)
          .select({ count: sql<number>`count(*)` })
          .from(usersTable)
          .where(eq(usersTable.email, email.value))
          .get();
        count = result?.count ?? 0;
      } else {
        const result = (await (this.db as DrizzleD1Database).all(
          sql`SELECT count(*) as count FROM users WHERE email = ${email.value}`,
        )) as { count: number }[];
        count = result?.[0]?.count ?? 0;
      }
      return count > 0;
    } catch (error) {
      this.logger.error('Error checking if user exists by email', error as Error, {
        email: email.value,
      });
      throw error;
    }
  }

  async updateStatus(userId: IdValue, status: USER_STATUS, verifiedAt?: Date): Promise<void> {
    try {
      await this.db
        .update(usersTable)
        .set({
          status,
          emailVerifiedAt: verifiedAt ?? null,
          updatedAt: new Date(),
        })
        .where(eq(usersTable.id, userId.value));

      this.logger.debug('User status updated successfully', { userId: userId.value, status });
    } catch (error) {
      this.logger.error('Error updating user status', error as Error);
      throw error;
    }
  }

  async changePassword(userId: IdValue, passwordHash: string): Promise<void> {
    try {
      await this.db
        .update(usersTable)
        .set({
          passwordHash,
          updatedAt: new Date(),
        })
        .where(eq(usersTable.id, userId.value));

      this.logger.debug('User password updated successfully', { userId: userId.value });
    } catch (error) {
      this.logger.error('Error updating user password', error as Error);
      throw error;
    }
  }

  async activate(userId: IdValue): Promise<void> {
    try {
      await this.db
        .update(usersTable)
        .set({
          status: USER_STATUS.ACTIVE,
          updatedAt: new Date(),
        })
        .where(eq(usersTable.id, userId.value));

      this.logger.debug('User activated successfully', { userId: userId.value });
    } catch (error) {
      this.logger.error('Error activating user', error as Error, { userId: userId.value });
      throw error;
    }
  }

  async suspend(userId: IdValue): Promise<void> {
    try {
      await this.db
        .update(usersTable)
        .set({
          status: USER_STATUS.SUSPENDED,
          updatedAt: new Date(),
        })
        .where(eq(usersTable.id, userId.value));

      this.logger.debug('User suspended successfully', { userId: userId.value });
    } catch (error) {
      this.logger.error('Error suspending user', error as Error, { userId: userId.value });
      throw error;
    }
  }

  /**
   * Verifica si el usuario está bloqueado por intentos fallidos o política de seguridad.
   * Retorna true si lockedUntil es una fecha futura.
   */
  async isUserLocked(userId: IdValue): Promise<boolean> {
    try {
      const result = await this.db
        .select()
        .from(usersTable)
        .where(eq(usersTable.id, userId.value))
        .limit(1);
      if (!result.length) return false;
      const lockedUntil = result[0].lockedUntil;
      if (!lockedUntil) return false;
      const lockedDate = new Date(lockedUntil);
      return lockedDate > new Date();
    } catch (error) {
      this.logger.error('Error checking if user is locked', error as Error, {
        userId: userId.value,
      });
      throw error;
    }
  }
}
