import { useEffect, useRef, useState } from 'react'
import { api } from './api'

export function useResource<T>(path: string | null, refresh = 0, interval = 0, shouldPoll?: (data: T) => boolean) {
  const [state, setState] = useState<{ path: string | null, data?: T, error?: string, checkedAt?: number }>({ path })
  useEffect(() => {
    if (path === null) return
    const resourcePath = path
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    async function read() {
      try {
        const data = await api<T>(resourcePath, { signal: controller.signal })
        if (controller.signal.aborted) return
        setState({ path, data, checkedAt: Date.now() })
        if (interval && (!shouldPoll || shouldPoll(data))) timer = setTimeout(read, interval)
      } catch (error) {
        if (controller.signal.aborted) return
        setState({ path, error: error instanceof Error ? error.message : '요청에 실패했습니다.' })
        if (interval) timer = setTimeout(read, interval)
      }
    }
    void read()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [path, refresh, interval, shouldPoll])
  return state.path === path ? state : { path }
}

export function useAction() {
  const active = useRef(false)
  const mounted = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  async function run<T>(request: () => Promise<T>, done?: (result: T) => void) {
    if (active.current) return
    active.current = true
    setBusy(true)
    setError('')
    try {
      const result = await request()
      if (mounted.current) done?.(result)
    } catch (failure) {
      if (mounted.current) setError(failure instanceof Error ? failure.message : '요청을 처리할 수 없습니다.')
    } finally {
      active.current = false
      if (mounted.current) setBusy(false)
    }
  }
  return { busy, error, setError, run }
}
