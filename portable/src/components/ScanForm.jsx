export default function ScanForm({
  value,
  onChange,
  onSubmit,
  disabled,
  inputRef,
}) {
  return (
    <form className="getinfo" onSubmit={onSubmit} noValidate>
      <label htmlFor="search-box">Enter Target Info(Domain/IP):</label>
      <br />
      <input
        ref={inputRef}
        type="text"
        name="ip"
        id="search-box"
        value={value}
        onChange={onChange}
        required
      />
      <br />
      <button id="btn" type="submit" disabled={disabled}>
        Scan Target
      </button>
    </form>
  );
}
