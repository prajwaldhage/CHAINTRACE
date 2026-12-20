// Highlight existing snippet and comparison text without evaluating it or inserting HTML.
export function CodeBlock({ children }: { children?: string }) {
  const tokens = children?.split(
    /("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\b(?:def|return|import|from|if|else|true|false|null)\b)/g,
  );
  return (
    <pre>
      {tokens?.map((token, i) =>
        i % 2 ? (
          <span key={i} className={/^["']/.test(token) ? "literal" : "keyword"}>
            {token}
          </span>
        ) : (
          token
        ),
      )}
    </pre>
  );
}
