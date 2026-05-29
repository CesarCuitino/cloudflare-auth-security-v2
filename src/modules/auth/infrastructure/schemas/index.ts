/**
 * Auth Schemas Index
 *
 * Re-exports all authentication-related schemas for easy importing
 */

// Common schemas
export * from './common.schema';

// Request/Response schemas by domain
export * from './registration.schema';
export * from './authentication.schema';
export * from './password.schema';
export * from './token.schema';
