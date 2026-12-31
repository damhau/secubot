import { Slot } from "@radix-ui/react-slot"
import type { ComponentProps } from "react"

import { cn } from "@/lib/cn"

const LOOKS = {
  primary: "border-petrol bg-petrol text-white hover:border-petrol-deep hover:bg-petrol-deep",
  danger: "border-danger bg-danger text-white hover:border-danger-deep hover:bg-danger-deep",
  outline: "border-[#c3ccd0] bg-panel text-ink hover:bg-ground",
  plain: "border-transparent bg-transparent px-1 text-petrol hover:underline",
}

export function Button({
  look = "outline",
  asChild,
  className,
  ...props
}: ComponentProps<"button"> & { look?: keyof typeof LOOKS; asChild?: boolean }) {
  const Tag = asChild ? Slot : "button"
  return (
    <Tag
      type={asChild ? undefined : "button"}
      className={cn(
        "inline-flex min-h-8 items-center justify-center gap-1.5 rounded-md border px-3 py-1 text-center text-sm font-medium no-underline hover:no-underline max-md:min-h-10",
        "disabled:border-line disabled:bg-ground disabled:text-quiet",
        LOOKS[look],
        className,
      )}
      {...props}
    />
  )
}
