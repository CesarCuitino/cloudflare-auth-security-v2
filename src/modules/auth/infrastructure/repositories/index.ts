import { D1TokenRepository } from './d1.token.repository';
import { D1SessionRepository } from './d1.session.repository';

export class D1AuthRepository {
  public readonly tokenRepository: D1TokenRepository;
  public readonly sessionRepository: D1SessionRepository;

  constructor(db: any) {
    this.tokenRepository = new D1TokenRepository(db);
    this.sessionRepository = new D1SessionRepository(db);
  }
}
