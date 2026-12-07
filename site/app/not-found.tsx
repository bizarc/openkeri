import Link from "next/link";

export default function NotFound() {
  return (
    <div className="mx-auto w-full max-w-2xl px-4 py-24 text-center">
      <h1 className="text-3xl font-semibold tracking-tight">This page does not exist</h1>
      <p className="mt-3 text-secondary">
        Go to the <Link href="/" className="font-medium text-accent-text underline">home page</Link>.
      </p>
    </div>
  );
}
