/// <reference types="vite/client" />

interface ImportMetaEnv {
    readonly VITE_IOS_APP_URL?: string;
    readonly VITE_ANDROID_APP_URL?: string;
}

declare module '*.css' {
    const content: string;
    export default content;
}

