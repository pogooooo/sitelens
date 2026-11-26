import { createContext, useContext, useState, type ReactNode, type Dispatch, type SetStateAction } from 'react'
import type { Observation, Topic } from './model'

export type ReviewReport = { topic: Topic, example: boolean, observations: Observation[], sourceText: string, filename: string, checkedAt: string }
type Draft = { source: string, filename: string, example: boolean, report?: ReviewReport, jsonMode?: boolean }
type Drafts = Partial<Record<Topic, Draft>>
const Context = createContext<[Drafts, Dispatch<SetStateAction<Drafts>>] | null>(null)
const empty: Draft = { source: '', filename: '', example: false }

export function FocusDraftProvider({ children }: { children: ReactNode }) {
  return <Context.Provider value={useState<Drafts>({})}>{children}</Context.Provider>
}

export function useFocusDraft(topic: Topic) {
  const [drafts, set] = useContext(Context)!
  const update = (patch: Partial<Draft>) => set(prev => ({ ...prev, [topic]: { ...empty, ...prev[topic], ...patch } }))
  return [drafts[topic] ?? empty, update] as const
}
