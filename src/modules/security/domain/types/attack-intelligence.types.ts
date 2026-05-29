/**
 * 🛡️ SECURITY MODULE - ATTACK INTELLIGENCE TYPES
 * Tipos para inteligencia de amenazas y análisis de ataques coordinados
 */

import type { ThreatLevel, PatternType, AttackCategory } from '../types';

// =====================
// TIPOS DE INTELIGENCIA DE AMENAZAS
// =====================

export interface ThreatIntelligence {
  id: string;
  sourceType: 'internal' | 'external' | 'community' | 'commercial';
  provider: string;
  confidence: number; // 0-100
  severity: ThreatLevel;
  lastUpdated: Date;
  expiresAt?: Date;
  metadata: Record<string, any>;
}

export interface MaliciousIP extends ThreatIntelligence {
  ipAddress: string;
  categories: AttackCategory[];
  firstSeen: Date;
  lastSeen: Date;
  activityCount: number;
  geolocation?: {
    country: string;
    city?: string;
    asn?: number;
  };
  associatedDomains?: string[];
  knownPorts?: number[];
}

export interface ThreatSignatureIntel extends ThreatIntelligence {
  signature: string;
  signatureType: 'regex' | 'hash' | 'pattern' | 'yara';
  category: AttackCategory;
  falsePositiveRate: number; // 0-100
  detectionAccuracy: number; // 0-100
  variants: string[];
  mitigationStrategies: string[];
}

export interface AttackCampaign extends ThreatIntelligence {
  campaignName: string;
  campaignType: PatternType;
  targetSectors: string[];
  attackVectors: AttackCategory[];
  indicators: {
    ips: string[];
    domains: string[];
    userAgents: string[];
    payloads: string[];
  };
  timeline: {
    startDate: Date;
    endDate?: Date;
    peakActivity?: Date;
  };
  attribution?: {
    group?: string;
    country?: string;
    motivation?: 'financial' | 'espionage' | 'activism' | 'unknown';
  };
}

// =====================
// ANÁLISIS DE PATRONES AVANZADOS
// =====================

export interface AttackPatternAnalysis {
  patternId: string;
  analysisDate: Date;
  timeWindow: {
    start: Date;
    end: Date;
    duration: number; // milliseconds
  };
  statistics: {
    totalRequests: number;
    uniqueIPs: number;
    uniqueEndpoints: number;
    successRate: number; // 0-100
    averageInterval: number; // milliseconds between requests
    peakRPS: number; // requests per second
  };
  geographicDistribution: Array<{
    country: string;
    requestCount: number;
    percentage: number;
  }>;
  temporalAnalysis: {
    hourlyDistribution: number[]; // 24 elements
    dayOfWeekPattern: number[]; // 7 elements
    seasonality: 'none' | 'hourly' | 'daily' | 'weekly';
  };
  correlations: Array<{
    metric: string;
    correlation: number; // -1 to 1
    significance: number; // 0-100
  }>;
}

export interface BehavioralFingerprint {
  id: string;
  ipAddress: string;
  fingerprintHash: string;
  characteristics: {
    requestFrequency: number; // requests per minute
    sessionDuration: number; // milliseconds
    endpointSequence: string[];
    headerPatterns: Record<string, string>;
    payloadSimilarity: number; // 0-100
    timingAnalysis: {
      averageDelay: number;
      variability: number;
      consistency: number; // 0-100
    };
  };
  anomalyScore: number; // 0-100
  classification: 'human' | 'bot' | 'crawler' | 'scanner' | 'unknown';
  confidence: number; // 0-100
  lastUpdated: Date;
}

// =====================
// INTELIGENCIA COLABORATIVA
// =====================

export interface ThreatSharingReport {
  id: string;
  reportType: 'incident' | 'indicator' | 'campaign' | 'vulnerability';
  severity: ThreatLevel;
  title: string;
  description: string;
  indicators: {
    ips?: string[];
    domains?: string[];
    hashes?: string[];
    signatures?: string[];
  };
  mitigations: Array<{
    strategy: string;
    effectiveness: number; // 0-100
    implementationCost: 'low' | 'medium' | 'high';
    timeToImplement: number; // hours
  }>;
  attribution?: {
    confidence: number; // 0-100
    threatActor?: string;
    campaign?: string;
    motivation?: string;
  };
  timeline: {
    firstObserved: Date;
    lastObserved: Date;
    reportedAt: Date;
  };
  metadata: {
    source: string;
    tlp: 'white' | 'green' | 'amber' | 'red'; // Traffic Light Protocol
    sharing: boolean;
    verified: boolean;
  };
}

export interface CollaborativeIntelligence {
  communityReports: ThreatSharingReport[];
  consensusScore: number; // 0-100
  verificationStatus: 'unverified' | 'pending' | 'verified' | 'disputed';
  contributingSources: Array<{
    source: string;
    reputation: number; // 0-100
    lastContribution: Date;
  }>;
  aggregatedMetrics: {
    totalObservations: number;
    geographicSpread: number; // number of countries
    temporalSpread: number; // days between first and last observation
    consensusLevel: number; // 0-100
  };
}

// =====================
// PREDICCIÓN Y FORECASTING
// =====================

export interface ThreatPrediction {
  predictionId: string;
  predictionDate: Date;
  targetTimeframe: {
    start: Date;
    end: Date;
  };
  predictedThreats: Array<{
    category: AttackCategory;
    probability: number; // 0-100
    estimatedImpact: ThreatLevel;
    confidence: number; // 0-100
    indicators: string[];
  }>;
  riskFactors: Array<{
    factor: string;
    weight: number; // 0-1
    current_level: number; // 0-100
    trend: 'increasing' | 'stable' | 'decreasing';
  }>;
  recommendations: Array<{
    action: string;
    priority: 'low' | 'medium' | 'high' | 'critical';
    timeline: string;
    expectedEffectiveness: number; // 0-100
  }>;
  modelMetadata: {
    algorithm: string;
    version: string;
    trainingData: {
      startDate: Date;
      endDate: Date;
      sampleSize: number;
    };
    accuracy: number; // 0-100
    lastUpdated: Date;
  };
}

export interface AttackVectorEvolution {
  vectorId: string;
  category: AttackCategory;
  evolutionTimeline: Array<{
    date: Date;
    variant: string;
    sophistication: number; // 0-100
    prevalence: number; // 0-100
    detection_difficulty: number; // 0-100
  }>;
  emergingTechniques: Array<{
    technique: string;
    firstObserved: Date;
    adoptionRate: number; // 0-100
    countermeasures: string[];
  }>;
  threatLandscape: {
    activeGroups: number;
    toolsInUse: string[];
    targetPreferences: string[];
    geopoliticalFactors: string[];
  };
}
