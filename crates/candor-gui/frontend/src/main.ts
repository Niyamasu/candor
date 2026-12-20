/**
 * Entry point: mounts the app. Everything it needs is bundled; it makes no network request.
 */
import { createApp } from 'vue';

import App from './App.vue';
import './styles.css';

createApp(App).mount('#app');
