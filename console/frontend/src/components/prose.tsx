/** Text by Claude or a scanner: its line breaks and `code` count, any other markup stays as it is. */
export function Prose({ text, className }: { text: string; className?: string }) {
  return (
    <p className={`max-w-[72ch] whitespace-pre-line wrap-anywhere ${className ?? ""}`}>
      {text.split(/`([^`\n]+)`/).map((part, i) => (i % 2 ? <code key={i}>{part}</code> : part))}
    </p>
  )
}
