import { type ComponentProps, Fragment, type ReactNode } from "react"

import { ApiError } from "@/api/client"
import { cn } from "@/lib/cn"

export function Page({
  title,
  note,
  crumbs,
  actions,
  className,
  children,
}: {
  title?: string
  note?: ReactNode
  /** The pages above this one. */
  crumbs?: ReactNode[]
  actions?: ReactNode
  className?: string
  children?: ReactNode
}) {
  return (
    <main>
      {title && (
        <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 border-b px-4 py-4 sm:px-7">
          <div className="min-w-0 flex-[1_1_20rem]">
            {crumbs && (
              <nav aria-label="Breadcrumb" className="mb-0.5 text-xs text-quiet">
                {crumbs.map((crumb, i) => (
                  <Fragment key={i}>
                    {i > 0 && <span aria-hidden> / </span>}
                    {crumb}
                  </Fragment>
                ))}
              </nav>
            )}
            <h1 className="wrap-anywhere">{title}</h1>
            {note && <div className="max-w-[90ch] text-sm text-quiet">{note}</div>}
          </div>
          {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
        </header>
      )}
      <div className={cn("flex max-w-7xl flex-col gap-6 px-4 pt-6 pb-12 sm:px-7", className)}>{children}</div>
    </main>
  )
}

export function Panel({ className, ...props }: ComponentProps<"section">) {
  return <section className={cn("rounded-panel border bg-panel p-4 text-sm", className)} {...props} />
}

/** The buttons at the bottom of a dialog or a panel with `p-5`. */
export function Actions({ children }: { children: ReactNode }) {
  return (
    <div className="-mx-5 mt-1 -mb-5 flex flex-wrap items-center justify-end gap-2 rounded-b-panel border-t bg-ground px-5 py-3">
      {children}
    </div>
  )
}

export function Figures({ items }: { items: { label: string; value: ReactNode; note?: ReactNode }[] }) {
  return (
    <dl className="grid gap-px overflow-hidden rounded-panel border bg-line grid-cols-2 xl:grid-cols-4">
      {items.map((f) => (
        <div key={f.label} className="flex flex-col bg-panel px-4 py-3">
          <dt className="text-xs text-quiet">{f.label}</dt>
          <dd className="text-xl leading-7.5 font-semibold tabular-nums">{f.value}</dd>
          {f.note && <dd className="text-xs text-quiet">{f.note}</dd>}
        </div>
      ))}
    </dl>
  )
}

export function Section({
  title,
  aside,
  note,
  children,
}: {
  title: string
  aside?: ReactNode
  note?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="flex flex-col gap-2.5">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <div>
          <h2>{title}</h2>
          {note && <p className="text-sm text-quiet">{note}</p>}
        </div>
        {aside}
      </div>
      {children}
    </section>
  )
}

/** Scrolls sideways on a narrow screen instead of squeezing its columns. */
export function Table({
  className,
  stacks,
  children,
}: {
  className?: string
  /** Shows each row as a block on a phone, for cells that make sense without their header. */
  stacks?: boolean
  children: ReactNode
}) {
  return (
    <div className="relative overflow-x-auto rounded-panel border bg-panel">
      <table
        className={cn(
          "w-full min-w-[50rem] border-collapse text-left text-sm [&_:is(td,th)]:px-4 [&_:is(td,th)]:align-middle",
          "[&_:is(tbody,tfoot)_:is(td,th)]:py-2.5 [&_tbody_th]:font-normal [&_tbody_tr+tr]:border-t [&_tfoot_tr]:border-t",
          "[&_thead]:border-b [&_thead]:bg-ground [&_thead_th]:py-2 [&_thead_th]:text-xs [&_thead_th]:font-medium [&_thead_th]:text-quiet",
          className,
          stacks &&
            "max-md:block max-md:min-w-0 max-md:[&_thead]:sr-only max-md:[&_:is(tbody,tr,td,th)]:block max-md:[&_:is(td,th)]:w-full max-md:[&_:is(tbody,tfoot)_:is(td,th)]:py-1 max-md:[&_tr]:py-2.5",
        )}
      >
        {children}
      </table>
    </div>
  )
}

export function Problem({ error, title }: { error: unknown; title?: string }) {
  if (!error) return null
  const text = error instanceof Error ? error.message : "The console can’t be reached."
  return (
    <div role="alert" className="rounded-md border border-attention/35 bg-attention/5 px-3 py-2 text-sm">
      {title && <strong className="block">{title}</strong>}
      <span className="whitespace-pre-line">{text}</span>
    </div>
  )
}

export const isMissing = (error: unknown) => error instanceof ApiError && error.status === 404

export function Loading({ what }: { what: string }) {
  return (
    <Page>
      <p role="status" className="text-quiet">
        Reading {what}…
      </p>
    </Page>
  )
}

export function Failed({ error, title }: { error: unknown; title: string }) {
  return (
    <Page>
      <Problem error={error} title={title} />
    </Page>
  )
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string
  hint?: ReactNode
  children: ReactNode
}) {
  return (
    <label className="flex flex-col gap-1 text-sm">
      <span className="font-medium">{label}</span>
      {children}
      {hint && <span className="text-xs text-quiet">{hint}</span>}
    </label>
  )
}

export function Check({ label, ...props }: { label: string } & ComponentProps<"input">) {
  return (
    <label className="flex items-center gap-2.5 text-sm max-md:min-h-10">
      <input type="checkbox" className="size-4 accent-petrol" {...props} />
      {label}
    </label>
  )
}
