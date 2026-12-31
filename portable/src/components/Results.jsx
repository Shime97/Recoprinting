export default function Results({ ip, provider, country }) {
  return (
    <div className="result">
      <h2>RESULTS</h2>
      <p>
        IP Address: <span id="ip">{ip}</span>
      </p>
      <p>
        Provider: <span id="provider">{provider}</span>
      </p>
      <p>
        Country: <span id="country">{country}</span>
      </p>
    </div>
  );
}
