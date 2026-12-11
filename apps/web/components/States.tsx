"use client";

export function EmptyState({ title, body }: { title: string; body: string }) {
  return (
    <div className="emptyState">
      <h3>{title}</h3>
      <p>{body}</p>
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return <div className="errorBanner">{message}</div>;
}

export function WarnBanner({ message }: { message: string }) {
  return <div className="warnBanner">{message}</div>;
}

export function OkBanner({ message }: { message: string }) {
  return <div className="okBanner">{message}</div>;
}

export function ControlledDemoBadge() {
  return <span className="controlledBadge">CONTROLLED DEMO DATA</span>;
}

export function Loading({ label }: { label: string }) {
  return <p className="loadingLine">{label}</p>;
}
