import './leyyo/guard.ts';

export { PassportSignInConfig } from './config/passport-sign-in.config.ts';
export { SignInFailedError } from './errors/sign-in-failed.error.ts';
export { SignInUnavailableError } from './errors/sign-in-unavailable.error.ts';
export {
  FEDERATED_IDENTITY,
  passportSignIn,
  type FederatedIdentity,
  type PassportRequest,
  type PassportSignIn,
  type PassportSignInOptions,
  type PassportStrategy,
  type SignInResult,
} from './passport-sign-in.ts';
