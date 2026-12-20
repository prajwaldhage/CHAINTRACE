"use client";
import { useEffect, useRef, useState } from "react";
import { ArrowUpRight, Bot, Send, Trash2, MessagesSquare } from "lucide-react";
import { Button } from "./button";
import { api, type Scan } from "./model";
import { overview, type Turn } from "./repository-chat";
import "./assistance.css";

export function Copilot({
  data,
  active,
  select,
  open,
  turns,
  save,
}: {
  data: Scan;
  active: number;
  select: (index: number) => void;
  open: (tab: number) => void;
  turns: Turn[];
  save: (turns: Turn[]) => void;
}) {
  const [question, ask] = useState("");
  const [pending, setPending] = useState("");
  const messages = useRef<HTMLDivElement>(null);
  const composer = useRef<HTMLTextAreaElement>(null);
  const mounted = useRef(true);
  const rows = data.report.rows;
  const selected = rows[active];
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  useEffect(() => {
    const log = messages.current;
    if (!log) return;
    const latest = log.lastElementChild as HTMLElement | null;
    if (latest) log.scrollTop = latest.offsetTop;
  }, [turns, pending]);

  async function send(input: string) {
    const text = input.trim();
    if (!text || pending) return;
    const turn: Turn = {
      text: "",
      source: "Copilot",
      question: text,
      index: selected ? active : undefined,
    };
    ask("");
    setPending(text);
    try {
      const res = await api("copilot/gemini", {
        id: data.source === "Fictional demo" ? "demo" : data.id,
        name: selected?.name,
        advisory: selected?.id,
        version: selected?.version,
        question: text,
        history: turns.map((t) => ({
          question: t.question,
          answer: t.text,
        })),
      });
      turn.text = res.text;
      turn.model = "gemini";
    } catch (error) {
      turn.text = "No answer was received from Gemini.";
      turn.notice =
        error instanceof Error ? error.message : "Gemini is unavailable.";
    } finally {
      if (mounted.current) setPending("");
    }
    if (!mounted.current) return;
    save([...turns, turn].slice(-40));
    composer.current?.focus();
  }

  return (
    <article className="copilot">
      <div className="line">
        <h2>
          <MessagesSquare />
          Repository chat
        </h2>
        <Button
          variant="outline"
          disabled={!turns.length || !!pending}
          onClick={() => {
            save([]);
            ask("");
          }}
        >
          <Trash2 />
          Clear chat
        </Button>
      </div>
      <div className="chatContext">
        <div>
          <b>{data.report.project}</b>
          <small>
            {data.report.head} / {data.source}
          </small>
        </div>
        {rows.length > 0 && (
          <select
            aria-label="Finding"
            value={active}
            disabled={!!pending}
            onChange={(e) => {
              select(+e.target.value);
            }}
          >
            {rows.map((row, i) => (
              <option key={i} value={i}>
                {row.name}@{row.version} / {row.id}
              </option>
            ))}
          </select>
        )}
        {selected && (
          <span className={"tag state-" + selected.status}>
            {selected.status}
          </span>
        )}
        {selected?.upgrade && <small>Candidate {selected.upgrade}</small>}
      </div>
      <div
        className="messages"
        role="log"
        aria-label="Repository conversation"
        ref={messages}
      >
        {!turns.length && !pending && (
          <div className="chatIntro">
            <Bot />
            <h3>Ask about this revision</h3>
            <p>{overview(data)}</p>
            <small>
              Answers use the saved scan, package inventory and reported paths.
              Source files outside the scan are unavailable.
            </small>
          </div>
        )}
        {turns.map((turn, i) => (
          <section key={i} className="chatTurn">
            <div className="question">{turn.question}</div>
            <div className="response">
              <b>
                <Bot />
                {turn.source}
              </b>
              {turn.notice && <small role="status">{turn.notice}</small>}
              <div>{turn.text}</div>
              {turn.index != null && (
                <div className="chatLinks">
                  <button
                    disabled={!!pending}
                    onClick={() => {
                      select(turn.index!);
                      open(4);
                    }}
                  >
                    Evidence paths <ArrowUpRight />
                  </button>
                  <button
                    disabled={!!pending}
                    onClick={() => {
                      select(turn.index!);
                      open(6);
                    }}
                  >
                    FixGuide <ArrowUpRight />
                  </button>
                </div>
              )}
            </div>
          </section>
        ))}
        {pending && (
          <section className="chatTurn">
            <div className="question">{pending}</div>
            <p role="status">
              Waiting for Copilot...
            </p>
          </section>
        )}
      </div>
      <div className="chatActions">
        {[
          "Summarize this scan",
          "What does Unknown mean?",
          "List dependencies",
          "What changed?",
          ...(selected ? ["Why this verdict?", "How do I fix it?"] : []),
        ].map((s) => (
          <button disabled={!!pending} key={s} onClick={() => send(s)}>
            {s}
          </button>
        ))}
      </div>
      <form
        className="composer"
        onSubmit={(e) => {
          e.preventDefault();
          void send(question);
        }}
      >
        <textarea
          rows={2}
          maxLength={500}
          aria-label="Question"
          ref={composer}
          value={question}
          placeholder="Ask about a package, advisory, path or fix..."
          onKeyDown={(e) => {
            if (
              e.key === "Enter" &&
              !e.shiftKey &&
              !e.nativeEvent.isComposing
            ) {
              e.preventDefault();
              void send(question);
            }
          }}
          onChange={(e) => ask(e.target.value)}
        />
        <div className="chatActions">
          <Button
            disabled={!question.trim() || !!pending}
            type="submit"
            aria-describedby="cloudDisclosure"
          >
            <Send />
            Send
          </Button>
        </div>
      </form>
      <small id="cloudDisclosure">
        <b>Send</b> sends your question, up to 40 saved chat turns and scan
        details (project, packages, findings and paths) to the configured
        Gemini model. API charges may apply. If Gemini is unavailable, no
        answer is generated.
      </small>
    </article>
  );
}
