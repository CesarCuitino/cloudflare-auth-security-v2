/**
 * Clase base para eventos de dominio
 */
export abstract class DomainEvent {
  public readonly occurredOn: Date;
  public readonly aggregateId: string;

  constructor(aggregateId: string) {
    this.aggregateId = aggregateId;
    this.occurredOn = new Date();
  }
}

/**
 * Interfaz para el bus de eventos de dominio
 */
export interface IDomainEventDispatcher {
  /**
   * Publica un evento de dominio
   */
  publish(event: any): void;

  /**
   * Publica múltiples eventos de dominio
   */
  publishAll(events: any[]): void;

  /**
   * Suscribe un manejador a un evento específico
   */
  subscribe(eventName: string, handler: (event: any) => void): void;

  /**
   * Almacena un evento temporalmente
   */
  addEvent(event: DomainEvent): void;

  /**
   * Obtiene todos los eventos almacenados
   */
  getEvents(): DomainEvent[];

  /**
   * Limpia los eventos almacenados
   */
  clearEvents(): void;
}

export class DomainEventDispatcher implements IDomainEventDispatcher {
  private handlers: { [eventName: string]: Array<(event: any) => void> } = {};
  private events: DomainEvent[] = [];

  publish(event: any): void {
    const eventName = event.constructor.name;
    const eventHandlers = this.handlers[eventName] || [];

    for (const handler of eventHandlers) {
      handler(event);
    }
  }

  publishAll(events: any[]): void {
    for (const event of events) {
      this.publish(event);
    }
  }

  subscribe(eventName: string, handler: (event: any) => void): void {
    if (!this.handlers[eventName]) {
      this.handlers[eventName] = [];
    }
    this.handlers[eventName].push(handler);
  }

  // Almacenar eventos temporalmente
  addEvent(event: DomainEvent): void {
    this.events.push(event);
  }

  // Obtener todos los eventos almacenados
  getEvents(): DomainEvent[] {
    return [...this.events];
  }

  // Limpiar eventos almacenados
  clearEvents(): void {
    this.events = [];
  }
}
