/**
 * 🔐 USER DTOs
 * Data Transfer Objects para el módulo de usuarios
 */

import { USER_STATUS, USER_ROLE } from '../../domain/constants/user.constants';
import { UserSnapshot } from '../../domain/entities/user.entities';
import type {
  ReadUsersQuery,
  PaginatedResult,
} from '../../domain/interfaces/user.repository.interfaces';

export interface UserProfileDto {
  name?: string;
  phone?: string;
  country?: string;
  language?: string;
  timezone?: string;
  avatarUrl?: string;
}

export interface UserDto {
  userId: string;
  email: string;
  role: USER_ROLE;
  status: USER_STATUS;
  emailVerifiedAt: Date | null;
  lockedUntil: Date | null;
  failedLoginAttempts: number;
  passwordChangedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date | null;
}
// DTOs
export interface CreateUserRequestDto {
  readonly email: string;
  readonly password: string;
}
export interface CreateUserResponseDto {
  id: string;
}

export interface ReadUsersRequestDto extends ReadUsersQuery {}
export interface ReadUsersResponseDto extends PaginatedResult<UserDto> {}

export interface UpdateUserRequestDto {
  readonly userId: string;
  readonly emailVerifiedAt: Date | null;
  readonly lockedUntil: Date | null;
  readonly failedLoginAttempts: number;
  readonly passwordChangedAt?: Date | null;
}
export interface UpdateUserResponseDto {
  id: string;
}

export interface DeleteUserRequestDto {
  id: string;
}
export interface DeleteUserResponseDto {
  id: string;
}

export interface FindUserByEmailRequestDto {
  email: string;
}
export interface FindUserByEmailResponseDto {
  user: UserDto | null;
}

export interface UpdateUserStatusRequestDto {
  status: USER_STATUS;
}

export interface UpdateUserRoleRequestDto {
  role: USER_ROLE;
}

export interface ChangePasswordRequestDto {
  userId: string;
  currentPassword: string;
  newPassword: string;
}

export interface ChangePasswordResponseDto {
  message: string;
}
export interface ChangedPasswordResponseDto {
  message: string;
}

export interface FindUserByIdRequestDto {
  userId: string;
}
export interface FindUserByIdResponseDto {
  user: UserDto | null;
}
/*
export interface VerifyEmailRequestDto {
  id:string;
  token: string;
}
export interface VerifyEmailResponseDto {}
*/
export interface ActivateRequestDto {
  userId: string;
}
export interface ActivateResponseDto {}

export interface SuspendRequestDto {
  userId: string;
}
export interface SuspendResponseDto {}

export function mapUserSnapshotToResponseDto(user: UserSnapshot): UserDto {
  return {
    userId: user.id,
    email: user.email,
    role: user.role,
    status: user.status,
    emailVerifiedAt: user.emailVerifiedAt ? new Date(user.emailVerifiedAt) : null,
    lockedUntil: user.lockedUntil ? new Date(user.lockedUntil) : null,
    failedLoginAttempts: user.failedLoginAttempts,
    passwordChangedAt: user.passwordChangedAt ? new Date(user.passwordChangedAt) : null,
    createdAt: new Date(user.createdAt),
    updatedAt: user.updatedAt ? new Date(user.updatedAt) : null,
  };
}
