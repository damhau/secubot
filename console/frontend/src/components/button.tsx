import { Slot } from "@radix-ui/react-slot"
import type { ComponentProps } from "react"

import { cn } from "@/lib/cn"

const LOOKS = {
  primary: "border-petrol bg-petrol text-white hover:border-petrol-deep hover:bg-petrol-deep hover:text-white",
  urgent:
    "border-attention bg-attention text-white hover:border-attention-deep hover:bg-attention-deep hover:text-white",
  outline: "border-petrol bg-transparent text-petrol hover:bg-petrol hover:text-white",
  onPetrol: "border-white bg-white text-petrol hover:bg-ground hover:text-petrol",
  plain: "border-transparent bg-transparent px-1 text-petrol underline hover:text-attention",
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
        "inline-flex items-center justify-center rounded-md border-[1.5px] px-4.5 py-2.5 text-center font-semibold no-underline",
        "disabled:border-rest disabled:bg-rest/40 disabled:text-quiet",
        LOOKS[look],
        className,
      )}
      {...props}
    />
  )
}
