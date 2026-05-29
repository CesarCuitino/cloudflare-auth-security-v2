/**
 * 🔐 USER REPOSITORY
 * Repositorio consolidado para la gestión de usuarios
 */

import { EmailValue } from '@/shared/domain/shared.value-objects';
import { USER_STATUS } from '../constants/user.constants';
import { UserSnapshot } from '../entities/user.entities';
import { IdValue } from '@/shared/domain/shared.value-objects';

/**
 * Interfaz del repositorio de usuarios
 */
export interface IUserRepository {
  create(user: UserSnapshot): Promise<void>;
  read(query: ReadUsersQuery): Promise<PaginatedResult<UserSnapshot>>;
  update(user: UserSnapshot): Promise<void>;
  delete(id: IdValue): Promise<void>;
  findUserById(id: IdValue): Promise<UserSnapshot | null>;
  findUserByEmail(email: EmailValue): Promise<UserSnapshot | null>;
  existsByEmail(email: EmailValue): Promise<boolean>;
  updateStatus(id: IdValue, status: USER_STATUS): Promise<void>;
  changePassword(id: IdValue, passwordHash: string): Promise<void>;
  activate(id: IdValue): Promise<void>;
  suspend(id: IdValue): Promise<void>;
  isUserLocked(id: IdValue): Promise<boolean>;
}

/**
 * Consulta para buscar usuarios con paginación y filtros
 */

export interface ReadUsersQuery {
  // Filtering options (generic search)
  // This allows for a flexible search across multiple fields or a specific 'search' field.
  search?: string;
  filters?: {
    id?: IdValue;
    email?: string;
    status?: USER_STATUS;
    creationDateRange?: { start?: Date; end?: Date };
  };

  // Pagination
  page?: number; // Current page number (default 1)
  limit?: number; // Number of items per page (default 10 or 20)

  // Sorting
  sortBy?: string; // Field to sort by (e.g., 'createdAt', 'email', 'name')
  sortOrder?: 'asc' | 'desc'; // Sort order ('ascending' or 'descending')

  // Projection (selecting specific fields to return)
  // This helps in optimizing data transfer if you don't need all fields.
  select?: string[]; // Array of field names to include (e.g., ['id', 'email', 'name'])
}

/**
 * Resultado de la consulta paginada
 */
export interface PaginatedResult<T> {
  data: T[];
  pagination: Pagination;
}

/**
 * Interfaz para la paginación
 */
export interface Pagination {
  total: number;
  page: number;
  limit: number;
  totalPages: number;
}
