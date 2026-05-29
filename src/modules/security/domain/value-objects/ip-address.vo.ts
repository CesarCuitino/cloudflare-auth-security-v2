/**
 * 🛡️ SECURITY MODULE - IP ADDRESS VALUE OBJECT
 * Value Object para representar direcciones IP con validaciones
 */

export class IPAddress {
  private readonly value: string;

  constructor(ip: string) {
    if (!this.isValidIP(ip)) {
      throw new Error(`IP address inválida: ${ip}`);
    }
    this.value = ip;
  }

  getValue(): string {
    return this.value;
  }

  isPrivate(): boolean {
    // RFC 1918 private address ranges
    const privateRanges = [
      /^10\./,
      /^172\.(1[6-9]|2[0-9]|3[01])\./,
      /^192\.168\./,
      /^127\./, // localhost
      /^169\.254\./, // link-local
    ];

    return privateRanges.some(range => range.test(this.value));
  }

  isIPv4(): boolean {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(this.value);
  }

  isIPv6(): boolean {
    return /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/.test(this.value);
  }

  getSubnet(mask: number): string {
    if (!this.isIPv4()) {
      throw new Error('Subnet calculation only supported for IPv4');
    }
    
    const parts = this.value.split('.').map(Number);
    const subnetMask = ~((1 << (32 - mask)) - 1);
    
    return parts.map(part => part & (subnetMask >>> 24)).join('.');
  }

  equals(other: IPAddress): boolean {
    return this.value === other.value;
  }

  toString(): string {
    return this.value;
  }

  private isValidIP(ip: string): boolean {
    // IPv4 validation
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (ipv4Regex.test(ip)) {
      const parts = ip.split('.').map(Number);
      return parts.every(part => part >= 0 && part <= 255);
    }

    // IPv6 validation (simplified)
    const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
    return ipv6Regex.test(ip);
  }
}
