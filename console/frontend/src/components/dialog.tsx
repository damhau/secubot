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
      className="dialog m-auto w-full overscroll-contain max-w-2xl rounded-panel bg-panel p-0 text-ink backdrop:bg-petrol-deep/55"
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
    >
      <div className="flex flex-col gap-5 p-6 sm:p-8">
        <div className="flex flex-col gap-1">
          <h2 id={`${id}-title`} className="text-[1.6rem] leading-tight">
            {title}
          </h2>
          {description && (
            <p id={`${id}-text`} className="text-quiet">
              {description}
            </p>
          )}
        </div>
        {children}
      </div>
    </dialog>
  )
}
