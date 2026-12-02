import { Form, Head } from "@inertiajs/react";

export default function MagicLinkConfirm({ action }: { action: string }) {
    return (
        <main className="mx-auto max-w-md space-y-4 px-5 py-12">
            <Head title="Sign in" />
            <h1 className="text-2xl font-semibold">Sign in</h1>
            <p>Confirm to sign in with this magic link.</p>
            <Form action={action} method="post" className="space-y-4">
                {({ processing }) => (
                    <>
                        <button type="submit" disabled={processing} className="rounded-md bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-60 dark:bg-slate-100 dark:text-slate-900">Confirm sign-in</button>
                    </>
                )}
            </Form>
        </main>
    );
}
