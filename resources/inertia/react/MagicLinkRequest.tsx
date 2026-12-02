import { Form, Head } from "@inertiajs/react";

export default function MagicLinkRequest({ action }: { action: string }) {
    return (
        <main className="mx-auto max-w-md space-y-4 px-5 py-12">
            <Head title="Sign in with a link" />
            <h1 className="text-2xl font-semibold">Sign in with a link</h1>
            <Form action={action} method="post" className="space-y-4">
                {({ errors, processing }) => (
                    <>
                        <div className="space-y-1">
                            <label htmlFor="email">Email address</label>
                            <input id="email" name="email" type="email" autoComplete="email" maxLength={254} required className="block w-full rounded-md border border-current/30 px-3 py-2" aria-invalid={Boolean(errors.email)} aria-describedby={errors.email ? "email-error" : undefined} />
                            {errors.email && <p id="email-error" role="alert">{errors.email}</p>}
                        </div>
                        <button type="submit" disabled={processing} className="rounded-md bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-60 dark:bg-slate-100 dark:text-slate-900">Email me a sign-in link</button>
                    </>
                )}
            </Form>
        </main>
    );
}
