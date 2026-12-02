<script lang="ts">
    import { Form, Head } from "@inertiajs/svelte";

    let { action }: { action: string } = $props();
</script>

<main class="mx-auto max-w-md space-y-4 px-5 py-12">
    <Head title="Sign in with a code" />
    <h1 class="text-2xl font-semibold">Sign in with a code</h1>
    <Form action={action} method="post" class="space-y-4">
        {#snippet children({ errors, processing })}
            <div class="space-y-1">
                <label for="email">Email address</label>
                <input id="email" name="email" type="email" autocomplete="email" maxlength="254" required class="block w-full rounded-md border border-current/30 px-3 py-2" aria-invalid={Boolean(errors.email)} aria-describedby={errors.email ? "email-error" : undefined} />
                {#if errors.email}
                    <p id="email-error" role="alert">{errors.email}</p>
                {/if}
            </div>
            <button type="submit" disabled={processing} class="rounded-md bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-60 dark:bg-slate-100 dark:text-slate-900">Email me a sign-in code</button>
        {/snippet}
    </Form>
</main>
