import type { IamJwtPayload } from '@axis-iam/vertex'
import type { MachinePrincipal } from '@axis-iam/vertex/server'

/** Augmented Express Request with IAM user info */
export interface IamRequest {
  user?: IamJwtPayload & { permissions: string[] }
  machine?: MachinePrincipal
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: IamJwtPayload & { permissions: string[] }
      machine?: MachinePrincipal
    }
  }
}
