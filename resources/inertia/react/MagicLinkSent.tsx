import { Head } from "@inertiajs/react";

export default function MagicLinkSent() {
    return (
        <main className="mx-auto max-w-md space-y-4 px-5 py-12">
            <Head title="Check your email" />
            <h1 className="text-2xl font-semibold">Check your email</h1>
            <p>If the email address matches an eligible account, you’ll receive a sign-in link.</p>
        </main>
    );
}
