// One labelled input with its hint and error wired up for assistive technology.
// Every form uses it, so the wiring stays the same on every screen.
export function InputField(props: {
  id: string;
  label: string;
  type: "text" | "password";
  autoComplete: string;
  hint?: string;
  error?: string;
  describedBy?: string;
}) {
  const { id, label, type, autoComplete, hint, error, describedBy } = props;
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const described = [describedBy, hint ? hintId : null, error ? errorId : null].filter(Boolean).join(" ") || undefined;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        name={id}
        type={type}
        autoComplete={autoComplete}
        required
        aria-invalid={error ? true : undefined}
        aria-describedby={described}
      />
      {hint && (
        <p id={hintId} className="hint">
          {hint}
        </p>
      )}
      {error && (
        <p id={errorId} role="alert" className="field-error">
          {error}
        </p>
      )}
    </div>
  );
}
