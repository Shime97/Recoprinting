export default function LookupPanels({ dns, whois }) {
  return (
    <div className="WHODNS">
      <div className="DNS">
        DNS
        <pre>{dns}</pre>
      </div>

      <div className="whois">
        WHOIS
        <pre>{whois}</pre>
      </div>
    </div>
  );
}
