import { createSignal, For, onMount, Show } from "solid-js"
import { Button } from "~/components/ui/button"
import { Badge } from "~/components/ui/badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "~/components/ui/table"

type Enrollment = { id: string; expectedHostname: string; createdAt: string; expiresAt: string }
type View = "loading" | "ready" | "signed-out" | "denied" | "error"

function displayTime(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
}

export default function App() {
  const query = new URLSearchParams(window.location.search)
  const loginNotice = query.get("login")
  if (loginNotice === "denied" || loginNotice === "error") {
    query.delete("login")
    const search = query.toString()
    history.replaceState(history.state, "", window.location.pathname + (search ? `?${search}` : "") + window.location.hash)
  }
  const [view, setView] = createSignal<View>("loading")
  const [rows, setRows] = createSignal<Enrollment[]>([])
  const [hasData, setHasData] = createSignal(false)
  const [busy, setBusy] = createSignal(false)
  const [stale, setStale] = createSignal(false)
  const [logoutError, setLogoutError] = createSignal(false)

  async function refresh() {
    if (busy()) return
    setBusy(true)
    setLogoutError(false)
    try {
      const response = await fetch("/api/v1/admin/enrollments", { credentials: "same-origin" })
      if (response.status === 401 || response.status === 403) {
        setRows([]); setHasData(false); setStale(false)
        setView(response.status === 403 || loginNotice === "denied" ? "denied" : "signed-out")
      } else if (!response.ok) {
        setStale(hasData()); setView(hasData() ? "ready" : "error")
      } else {
        const result = await response.json() as { enrollments: Enrollment[] | null }
        setRows(result.enrollments ?? []); setHasData(true); setStale(false); setView("ready")
      }
    } catch {
      setStale(hasData()); setView(hasData() ? "ready" : "error")
    } finally { setBusy(false) }
  }

  async function signOut() {
    if (busy()) return
    setBusy(true); setLogoutError(false)
    try {
      const response = await fetch("/admin/auth/logout", { method: "POST", credentials: "same-origin" })
      if (response.status !== 204) throw new Error("logout failed")
      setRows([]); setHasData(false); setStale(false); setView("signed-out")
    } catch { setLogoutError(true) }
    finally { setBusy(false) }
  }

  onMount(refresh)
  return (
    <>
      <header class="masthead">
        <div class="masthead-inner">
          <div class="brand"><span class="brand-name">Gamescale</span><span class="brand-divider" aria-hidden="true"></span><span class="brand-label">Control plane</span></div>
          <Show when={view() === "ready"}>
            <div class="actions">
              <Button variant="outline" size="sm" disabled={busy()} onClick={refresh}>Refresh</Button>
              <Button variant="ghost" size="sm" disabled={busy()} onClick={signOut}>Sign out</Button>
            </div>
          </Show>
        </div>
      </header>
      <main class="content">
        <div class="heading-row"><div><h1>Enrollment queue</h1><p class="introduction">Review devices awaiting administrator approval.</p></div>
          <Show when={view() === "ready"}><Badge variant="warning" class="count">{rows().length} pending</Badge></Show>
        </div>
        <div aria-live="polite" class="status-region">
          <Show when={view() === "loading"}><p>Loading enrollment queue</p></Show>
          <Show when={view() === "signed-out" || view() === "denied"}>
            <div class="state-panel">
              <p class="state-title">{view() === "denied" ? "An administrator account is required." : loginNotice === "error" ? "Sign-in failed. Try again." : "Sign in to view the enrollment queue."}</p>
              <Button as="a" href="/admin/auth/login">Sign in with Google</Button>
            </div>
          </Show>
          <Show when={view() === "error"}><div class="state-panel"><p class="state-title">Could not load enrollments.</p><Button variant="outline" onClick={refresh} disabled={busy()}>Retry</Button></div></Show>
          <Show when={stale()}><p class="notice">Could not load enrollments. Displayed data is stale. <Button variant="link" onClick={refresh} disabled={busy()}>Retry</Button></p></Show>
          <Show when={logoutError()}><p class="notice">Could not sign out. Try again.</p></Show>
          <Show when={view() === "ready" && busy()}><p class="working">Working…</p></Show>
        </div>
        <Show when={view() === "ready"}>
          <div class="ledger">
            <Table class="ledger-table">
              <TableHeader><TableRow><TableHead scope="col">Device</TableHead><TableHead scope="col">Requested</TableHead><TableHead scope="col">Expires</TableHead></TableRow></TableHeader>
              <TableBody><For each={rows()}>{row => <TableRow><TableCell class="hostname">{row.expectedHostname}</TableCell><TableCell class="timestamp"><time dateTime={row.createdAt}>{displayTime(row.createdAt)}</time></TableCell><TableCell class="timestamp"><time dateTime={row.expiresAt}>{displayTime(row.expiresAt)}</time></TableCell></TableRow>}</For></TableBody>
            </Table>
            <Show when={rows().length === 0}><p class="empty-state">No enrollments awaiting approval.</p></Show>
          </div>
        </Show>
      </main>
    </>
  )
}
