import { type ReactNode, useEffect, useId, useRef } from "react"

/** Rendered only while it's open. Closes when the caller stops rendering it. */
export function Dialog({
  onClose,
  title,
  description,
  children,
}: {
  onClose: () => void
  title: string
  description?: ReactNode
  children: ReactNode
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const id = useId()
  useEffect(() => {
    const element = dialog.current
    element?.showModal()
    return () => element?.close()
  }, [])
  return (
    <dialog
      ref={dialog}
      aria-labelledby={`${id}-title`}
      aria-describedby={description ? `${id}-text` : undefined}
      className="dialog m-auto w-full overscroll-contain max-w-xl rounded-panel border bg-panel p-0 text-ink shadow-xl backdrop:bg-ink/40"
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
    >
      <div className="flex flex-col gap-4 p-5">
        <div className="flex flex-col gap-0.5">
          <h2 id={`${id}-title`} className="text-[1rem]">
            {title}
          </h2>
          {description && (
            <p id={`${id}-text`} className="text-sm text-quiet">
              {description}
            </p>
          )}
        </div>
        {children}
      </div>
    </dialog>
  )
}
