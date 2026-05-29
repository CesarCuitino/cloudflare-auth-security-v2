/**
 * 🛡️ SECURITY MODULE - VALIDATION SCHEMAS
 * Esquemas de validación para endpoints de seguridad usando Zod
 */

import { z } from 'zod';

// Schema para detectar amenazas
export const DetectThreatSchema = z.object({
  method: z.string().min(1),
  endpoint: z.string().min(1),
  payload: z.string().optional(),
  headers: z.record(z.string()),
  userAgent: z.string().min(1),
  ipAddress: z.string().ip(),
  sessionData: z.object({
    sessionId: z.string().optional(),
    userId: z.string().optional(),
  }).optional(),
});

// Schema para bloquear IP
export const BlockIPSchema = z.object({
  ipAddress: z.string().ip(),
  reason: z.string().min(1),
  severity: z.enum(['low', 'medium', 'high', 'critical']),
  evidence: z.object({
    eventIds: z.array(z.string()),
    attackTypes: z.array(z.string()),
    detectionRules: z.array(z.string()),
    riskScore: z.number().min(0).max(100),
  }),
  blockDuration: z.object({
    type: z.enum(['temporary', 'permanent']),
    hours: z.number().positive().optional(),
  }).optional(),
  metadata: z.object({
    analyst: z.string().optional(),
    source: z.string().optional(),
    notes: z.string().optional(),
  }).optional(),
});

// Schema para desbloquear IP
export const UnblockIPSchema = z.object({
  reason: z.string().min(1),
  analyst: z.string().min(1),
});

// Schema para analizar patrones
export const AnalyzePatternsSchema = z.object({
  timeRange: z.object({
    startDate: z.string().datetime(),
    endDate: z.string().datetime(),
  }),
  analysisType: z.enum(['anomaly_detection', 'pattern_recognition', 'comprehensive']),
  targetScope: z.object({
    ipAddresses: z.array(z.string().ip()).optional(),
    endpoints: z.array(z.string()).optional(),
    attackTypes: z.array(z.string()).optional(),
  }).optional(),
  options: z.object({
    includeFingerprints: z.boolean().optional(),
    minConfidenceThreshold: z.number().min(0).max(1).optional(),
    maxResults: z.number().positive().optional(),
  }).optional(),
});

// Schema para consultar IPs bloqueadas
export const GetBlockedIPsQuerySchema = z.object({
  severity: z.string().optional(),
  blockType: z.enum(['temporary', 'permanent']).optional(),
  isExpired: z.string().optional(),
  page: z.string().optional(),
  limit: z.string().optional(),
  sortBy: z.enum(['blockedAt', 'expiresAt', 'riskScore']).optional(),
  sortOrder: z.enum(['asc', 'desc']).optional(),
});

// Tipos exportados para uso en controladores
export type DetectThreatInput = z.infer<typeof DetectThreatSchema>;
export type BlockIPInput = z.infer<typeof BlockIPSchema>;
export type UnblockIPInput = z.infer<typeof UnblockIPSchema>;
export type AnalyzePatternsInput = z.infer<typeof AnalyzePatternsSchema>;
export type GetBlockedIPsQuery = z.infer<typeof GetBlockedIPsQuerySchema>;
