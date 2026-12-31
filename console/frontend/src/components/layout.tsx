import type { ComponentProps, ReactNode } from "react"

import { ApiError } from "@/api/client"
import { cn } from "@/lib/cn"

export function Page({ className, ...props }: ComponentProps<"main">) {
  return (
    <main
      className={cn(
        "mx-auto flex w-full max-w-[1240px] flex-col gap-9 px-4 pt-8 pb-14 sm:px-8 sm:pt-11",
        className,
      )}
      {...props}
    />
  )
}

export function Panel({ className, ...props }: ComponentProps<"section">) {
  return <section className={cn("rounded-panel bg-panel p-6 sm:px-7", className)} {...props} />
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
    <section className="flex flex-col gap-3.5">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div>
          <h2>{title}</h2>
          {note && <p className="text-quiet">{note}</p>}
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
    <div className="overflow-x-auto rounded-panel bg-panel">
      <table
        className={cn(
          "w-full min-w-[56rem] border-collapse text-left [&_td]:align-top [&_th]:align-top",
          "[&_td]:px-5 [&_td]:py-3.5 [&_th]:px-5 [&_th]:py-3.5 [&_tbody_th]:font-normal",
          "[&_thead_th]:py-3 [&_thead_th]:text-sm [&_thead_th]:font-semibold [&_thead_th]:text-quiet",
          "[&_tbody_tr]:border-t [&_tfoot_tr]:border-t",
          className,
          stacks &&
            "max-md:block max-md:min-w-0 max-md:[&_thead]:sr-only max-md:[&_:is(tbody,tr,td,th)]:block max-md:[&_:is(td,th)]:w-full max-md:[&_tbody_:is(td,th)]:py-1.5 max-md:[&_tr]:py-3",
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
    <div role="alert" className="rounded-md border-l-4 border-attention bg-ground px-4 py-3">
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
      <Panel>
        <Problem error={error} title={title} />
      </Panel>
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
    <label className="flex flex-col gap-1.5">
      <span className="font-semibold">{label}</span>
      {children}
      {hint && <span className="text-sm text-quiet">{hint}</span>}
    </label>
  )
}

export function Check({ label, ...props }: { label: string } & ComponentProps<"input">) {
  return (
    <label className="flex min-h-11 items-center gap-3">
      <input type="checkbox" className="size-5 accent-petrol" {...props} />
      {label}
    </label>
  )
}
