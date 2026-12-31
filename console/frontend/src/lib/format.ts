const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" })
const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long" })
const dayYear = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric" })
const shortDay = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" })
const dollars = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" })

export const money = (n: number) => dollars.format(n)
export const wholeMoney = (n: number) => `$${Math.round(n).toLocaleString("en-US")}`

const midnight = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()
export const daysBetween = (from: Date, to: Date) =>
  Math.round((midnight(to) - midnight(from)) / 86_400_000)

export function dateText(iso: string, now = new Date()): string {
  const at = new Date(iso)
  return (at.getFullYear() === now.getFullYear() ? day : dayYear).format(at)
}

/** Such as "yesterday at 12:11"; far dates have no time. */
export function when(iso: string, now = new Date()): string {
  const at = new Date(iso)
  const days = daysBetween(at, now)
  const names: Record<number, string> = { [-1]: "tomorrow", 0: "today", 1: "yesterday" }
  if (days in names) return `${names[days]} at ${time.format(at)}`
  return dateText(iso, now)
}

/** The same inside a sentence: "on 3 May", but "yesterday at 12:11". */
export function onWhen(iso: string, now = new Date()): string {
  const text = when(iso, now)
  return /^\d/.test(text) ? `on ${text}` : text
}

export const weekText = (isoDate: string) => shortDay.format(new Date(`${isoDate}T00:00:00Z`))

/** An hour of the day in UTC, as the reader's own time. */
export function localTime(utcHour: number, now = new Date()): string {
  return time.format(
    new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), utcHour)),
  )
}

export function duration(from: string, to: string): string {
  const minutes = Math.round((new Date(to).getTime() - new Date(from).getTime()) / 60_000)
  if (minutes < 1) return "less than a minute"
  if (minutes < 60) return count(minutes, "minute")
  const rest = minutes % 60
  return count(Math.floor(minutes / 60), "hour") + (rest ? ` ${count(rest, "minute")}` : "")
}

export const count = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`

export const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)

export function list(items: string[]): string {
  if (items.length < 2) return items.join("")
  return `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`
}
