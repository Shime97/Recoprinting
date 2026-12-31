import { useRef, useState } from "react";
import Header from "./components/Header.jsx";
import ScanForm from "./components/ScanForm.jsx";
import Results from "./components/Results.jsx";
import LookupPanels from "./components/LookupPanels.jsx";
import {
  INITIAL_RESULT,
  LOADING_RESULT,
  normalizeTarget,
  scanTarget,
} from "./lib/lookup.js";

export default function App() {
  const [query, setQuery] = useState("");
  const [result, setResult] = useState(INITIAL_RESULT);
  const [isScanning, setIsScanning] = useState(false);
  const searchBoxRef = useRef(null);

  async function runScan(event) {
    event.preventDefault();

    const target = normalizeTarget(query);
    if (!target) {
      searchBoxRef.current?.focus();
      return;
    }

    setResult(LOADING_RESULT);
    setIsScanning(true);

    try {
      setResult(await scanTarget(target));
    } finally {
      setIsScanning(false);
    }
  }

  return (
    <>
      <Header />
      <div className="container">
        <ScanForm
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onSubmit={runScan}
          disabled={isScanning}
          inputRef={searchBoxRef}
        />
        <Results
          ip={result.ip}
          provider={result.provider}
          country={result.country}
        />
        <LookupPanels dns={result.dns} whois={result.whois} />
      </div>
    </>
  );
}
