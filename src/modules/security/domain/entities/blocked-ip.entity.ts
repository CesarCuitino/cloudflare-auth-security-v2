/**
 * 🛡️ SECURITY MODULE - BLOCKED IP ENTITY
 * Entidad de dominio para IPs bloqueadas
 */

import type { ThreatLevel } from '../types';
import { IPAddress } from '../value-objects/ip-address.vo';
import { IdValue } from '@/shared/domain/shared.value-objects';

// Interfaz para la creación de IPs bloqueadas
export interface BlockedIPProps {
  id?: string;
  ipAddress: IPAddress;
  reason: string;
  threatLevel: ThreatLevel;
  blockCount?: number;
  firstBlockedAt?: Date;
  lastBlockedAt?: Date;
  expiresAt?: Date;
  isPermanent?: boolean;
  whitelistRequested?: boolean;
  createdAt?: Date;
  updatedAt?: Date;
}

// Interfaz para snapshot de IP bloqueada
export interface BlockedIPSnapshot {
  id: string;
  ipAddress: string;
  reason: string;
  threatLevel: ThreatLevel;
  blockCount: number;
  firstBlockedAt: Date;
  lastBlockedAt: Date;
  expiresAt?: Date;
  isPermanent: boolean;
  whitelistRequested: boolean;
  createdAt: Date;
  updatedAt: Date;
}

/**
 * BlockedIP - Entidad principal de IP bloqueada
 */
export class BlockedIPEntity {
  readonly id: IdValue;
  readonly ipAddress: IPAddress;
  readonly reason: string;
  readonly threatLevel: ThreatLevel;
  readonly blockCount: number;
  readonly firstBlockedAt: Date;
  readonly lastBlockedAt: Date;
  readonly expiresAt?: Date;
  readonly isPermanent: boolean;
  readonly whitelistRequested: boolean;
  readonly createdAt: Date;
  readonly updatedAt: Date;

  private constructor(props: BlockedIPProps) {
    // Generar ID si no se proporciona
    this.id = props.id ? new IdValue(props.id) : new IdValue();
    this.ipAddress = props.ipAddress;
    this.reason = props.reason;
    this.threatLevel = props.threatLevel;
    this.blockCount = props.blockCount || 1;
    this.firstBlockedAt = props.firstBlockedAt || new Date();
    this.lastBlockedAt = props.lastBlockedAt || new Date();
    this.expiresAt = props.expiresAt;
    this.isPermanent = props.isPermanent || false;
    this.whitelistRequested = props.whitelistRequested || false;
    this.createdAt = props.createdAt || new Date();
    this.updatedAt = props.updatedAt || new Date();
  }

  /**
   * Verifica si el bloqueo ha expirado
   */
  isExpired(): boolean {
    if (this.isPermanent) {
      return false;
    }
    
    if (!this.expiresAt) {
      return false;
    }
    
    return new Date() > this.expiresAt;
  }

  /**
   * Verifica si es un bloqueo temporal
   */
  isTemporary(): boolean {
    return !this.isPermanent && !!this.expiresAt;
  }

  /**
   * Incrementa el contador de bloqueos
   */
  incrementBlockCount(): BlockedIPEntity {
    return new BlockedIPEntity({
      id: this.id.value,
      ipAddress: this.ipAddress,
      reason: this.reason,
      threatLevel: this.threatLevel,
      blockCount: this.blockCount + 1,
      firstBlockedAt: this.firstBlockedAt,
      lastBlockedAt: new Date(),
      expiresAt: this.expiresAt,
      isPermanent: this.isPermanent,
      whitelistRequested: this.whitelistRequested,
      createdAt: this.createdAt,
      updatedAt: new Date(),
    });
  }

  /**
   * Verifica si es elegible para whitelist automático
   */
  isEligibleForAutoWhitelist(): boolean {
    // Solo bloqueos temporales con baja amenaza pueden ser considerados
    return this.isTemporary() && 
           this.threatLevel === 'low' && 
           this.blockCount === 1 &&
           !this.whitelistRequested;
  }

  /**
   * Snapshot para persistencia
   */
  toSnapshot(): BlockedIPSnapshot {
    return {
      id: this.id.value,
      ipAddress: this.ipAddress.getValue(),
      reason: this.reason,
      threatLevel: this.threatLevel,
      blockCount: this.blockCount,
      firstBlockedAt: this.firstBlockedAt,
      lastBlockedAt: this.lastBlockedAt,
      expiresAt: this.expiresAt,
      isPermanent: this.isPermanent,
      whitelistRequested: this.whitelistRequested,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    };
  }

  /**
   * Crea una instancia desde un snapshot
   */
  static fromSnapshot(snapshot: BlockedIPSnapshot): BlockedIPEntity {
    return new BlockedIPEntity({
      id: snapshot.id,
      ipAddress: new IPAddress(snapshot.ipAddress),
      reason: snapshot.reason,
      threatLevel: snapshot.threatLevel,
      blockCount: snapshot.blockCount,
      firstBlockedAt: snapshot.firstBlockedAt,
      lastBlockedAt: snapshot.lastBlockedAt,
      expiresAt: snapshot.expiresAt,
      isPermanent: snapshot.isPermanent,
      whitelistRequested: snapshot.whitelistRequested,
      createdAt: snapshot.createdAt,
      updatedAt: snapshot.updatedAt,
    });
  }

  // Método estático privado para creación (siguiendo el patrón de UserEntity)
  static _create(props: BlockedIPProps): BlockedIPEntity {
    return new BlockedIPEntity(props);
  }
}

/**
 * Clase dedicada para métodos de fábrica
 */
export class BlockedIPFactory {
  static create(props: BlockedIPProps): BlockedIPEntity {
    return BlockedIPEntity._create(props);
  }

  static createTemporaryBlock(
    ipAddress: IPAddress,
    reason: string,
    threatLevel: ThreatLevel,
    durationInHours: number,
    additionalProps: Partial<BlockedIPProps> = {}
  ): BlockedIPEntity {
    const expiresAt = new Date();
    expiresAt.setHours(expiresAt.getHours() + durationInHours);

    return BlockedIPEntity._create({
      ipAddress,
      reason,
      threatLevel,
      expiresAt,
      isPermanent: false,
      ...additionalProps,
    });
  }

  static createPermanentBlock(
    ipAddress: IPAddress,
    reason: string,
    threatLevel: ThreatLevel,
    additionalProps: Partial<BlockedIPProps> = {}
  ): BlockedIPEntity {
    return BlockedIPEntity._create({
      ipAddress,
      reason,
      threatLevel,
      isPermanent: true,
      expiresAt: undefined,
      ...additionalProps,
    });
  }
}
