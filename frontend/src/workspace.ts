import { useOutletContext } from 'react-router-dom'
import type { Health, Session } from './api'

export type Workspace = {
  health?: Health,
  session: Session,
  checkGrant: () => Promise<void>,
  setSession: (session: Session) => void,
}

export function useWorkspace() {
  return useOutletContext<Workspace>()
}
