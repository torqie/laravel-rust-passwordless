import { Form, Head } from "@inertiajs/react";

export default function LoginCodeVerify({ action, email }: { action: string; email: string }) {
    return (
        <main className="mx-auto max-w-md space-y-4 px-5 py-12">
            <Head title="Enter your sign-in code" />
            <h1 className="text-2xl font-semibold">Enter your sign-in code</h1>
            <p>If the email address matches an eligible account, you’ll receive a sign-in code.</p>
            <Form action={action} method="post" className="space-y-4" resetOnError={["code"]} resetOnSuccess>
                {({ errors, processing }) => (
                    <>
                        <div className="space-y-1">
                            <label htmlFor="email">Email address</label>
                            <input id="email" name="email" type="email" autoComplete="email" maxLength={254} defaultValue={email} required className="block w-full rounded-md border border-current/30 px-3 py-2" aria-invalid={Boolean(errors.email)} aria-describedby={errors.email ? "email-error" : undefined} />
                            {errors.email && <p id="email-error" role="alert">{errors.email}</p>}
                        </div>
                        <div className="space-y-1">
                            <label htmlFor="code">Sign-in code</label>
                            <input id="code" name="code" type="text" autoComplete="one-time-code" autoCapitalize="off" spellCheck={false} maxLength={32} required className="block w-full rounded-md border border-current/30 px-3 py-2" aria-invalid={Boolean(errors.code)} aria-describedby={errors.code ? "code-error" : undefined} />
                            {errors.code && <p id="code-error" role="alert">{errors.code}</p>}
                        </div>
                        <button type="submit" disabled={processing} className="rounded-md bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-60 dark:bg-slate-100 dark:text-slate-900">Sign in</button>
                    </>
                )}
            </Form>
        </main>
    );
}
