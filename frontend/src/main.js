const h = React.createElement;
import { App } from './components/App.js';
import { ErrorBoundary } from './components/ErrorBoundary.js';

const rootNode = document.getElementById("app-root");
// App-level boundary: last line of defence if the layout/session code itself throws.
ReactDOM.createRoot(rootNode).render(h(ErrorBoundary, { scope: "app" }, h(App)));
