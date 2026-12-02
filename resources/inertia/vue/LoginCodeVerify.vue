<script setup lang="ts">
    import { Form, Head } from "@inertiajs/vue3";

    defineProps<{ action: string; email: string }>();
</script>

<template>
    <main class="mx-auto max-w-md space-y-4 px-5 py-12">
        <Head title="Enter your sign-in code" />
        <h1 class="text-2xl font-semibold">Enter your sign-in code</h1>
        <p>If the email address matches an eligible account, you’ll receive a sign-in code.</p>
        <Form :action="action" #default="{ errors, processing }" method="post" class="space-y-4" :reset-on-error="['code']" reset-on-success>
            <div class="space-y-1">
                <label for="email">Email address</label>
                <input id="email" name="email" type="email" autocomplete="email" maxlength="254" :value="email" required class="block w-full rounded-md border border-current/30 px-3 py-2" :aria-invalid="Boolean(errors.email)" :aria-describedby="errors.email ? 'email-error' : undefined" />
                <p v-if="errors.email" id="email-error" role="alert">{{ errors.email }}</p>
            </div>
            <div class="space-y-1">
                <label for="code">Sign-in code</label>
                <input id="code" name="code" type="text" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" maxlength="32" required class="block w-full rounded-md border border-current/30 px-3 py-2" :aria-invalid="Boolean(errors.code)" :aria-describedby="errors.code ? 'code-error' : undefined" />
                <p v-if="errors.code" id="code-error" role="alert">{{ errors.code }}</p>
            </div>
            <button type="submit" :disabled="processing" class="rounded-md bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-60 dark:bg-slate-100 dark:text-slate-900">Sign in</button>
        </Form>
    </main>
</template>
