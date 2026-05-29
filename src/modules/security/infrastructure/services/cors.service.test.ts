/**
 * 🛡️ SECURITY MODULE - CORS SERVICE TESTS
 * Tests para el servicio de CORS migrado
 */

import { describe, test, expect } from 'vitest';
import { CorsService } from './cors.service';
import type { Bindings } from '@/config/env';

describe('CorsService', () => {
  
  test('crea middleware de CORS con configuración por defecto', () => {
    const mockEnv = {} as Bindings;
    const corsMiddleware = CorsService.createSecureCors(mockEnv);
    
    expect(corsMiddleware).toBeDefined();
  });

  test('crea middleware de CORS con orígenes personalizados', () => {
    const mockEnv = {
      ALLOWED_ORIGINS: 'https://example.com,https://app.example.com',
    } as Bindings;
    
    const corsMiddleware = CorsService.createSecureCors(mockEnv);
    
    expect(corsMiddleware).toBeDefined();
  });
});
