<script setup lang="ts">
    import { Form, Head } from "@inertiajs/vue3";

    defineProps<{ action: string }>();
</script>

<template>
    <main class="mx-auto max-w-md space-y-4 px-5 py-12">
        <Head title="Sign in" />
        <h1 class="text-2xl font-semibold">Sign in</h1>
        <p>Confirm to sign in with this magic link.</p>
        <Form :action="action" #default="{ processing }" method="post" class="space-y-4">
            <button type="submit" :disabled="processing" class="rounded-md bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-60 dark:bg-slate-100 dark:text-slate-900">Confirm sign-in</button>
        </Form>
    </main>
</template>
