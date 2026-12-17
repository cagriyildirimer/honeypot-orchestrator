const h = React.createElement;

// Catches render/lifecycle errors in its subtree so a single broken page or
// panel shows an error card instead of blanking the whole SPA.
// Props:
//   scope    - "app" | "page" | "panel" (affects wording/styling only)
//   title    - optional heading for the error card
//   resetKey - when this value changes the boundary resets automatically
//              (e.g. the current page key, so navigating away recovers)
export class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
    this.handleRetry = this.handleRetry.bind(this);
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    // Keep details in the console for operators/devs; never render the stack.
    console.error(`[ErrorBoundary:${this.props.scope || "page"}]`, error, info && info.componentStack);
  }

  componentDidUpdate(prevProps) {
    if (this.state.error && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  handleRetry() {
    this.setState({ error: null });
  }

  render() {
    if (!this.state.error) {
      return this.props.children;
    }

    const scope = this.props.scope || "page";
    const title = this.props.title
      || (scope === "app" ? "The panel failed to load" : scope === "panel" ? "This panel could not be displayed" : "This section could not be loaded");
    const message = this.state.error && this.state.error.message ? String(this.state.error.message) : "Unknown error";

    const actions = [
      h("button", { key: "retry", type: "button", className: "button", onClick: this.handleRetry }, "Try again"),
    ];
    if (scope === "app") {
      actions.push(
        h("button", { key: "reload", type: "button", className: "button secondary", onClick: () => window.location.reload() }, "Reload page")
      );
    }

    return h(
      "section",
      { className: `panel error-boundary-card error-boundary-${scope}`, role: "alert" },
      h("h2", null, title),
      h("p", null, scope === "app"
        ? "An unexpected error occurred. Try again or reload the page."
        : "Other parts of the panel keep working. You can retry this section; if the problem persists, reload the page."),
      // React renders this as text, so an attacker-influenced message is not interpreted as HTML.
      h("pre", { className: "error-boundary-message" }, message.slice(0, 500)),
      h("div", { className: "error-boundary-actions" }, actions)
    );
  }
}
