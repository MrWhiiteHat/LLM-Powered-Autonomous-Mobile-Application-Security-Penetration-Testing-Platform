/**
 * Shared Stitch AegisAPK Sidebar + Top Bar Shell for standalone documentation & info pages
 * (about.html, features.html, how-it-works.html, docs.html).
 */
(function () {
  function buildShell(activePage) {
    const sidebarHtml = `
      <div id="sidebar-backdrop" onclick="window.__toggleDocSidebar()" class="fixed inset-0 bg-surface/80 z-30 lg:hidden" hidden></div>
      <aside id="app-sidebar" class="fixed lg:sticky lg:top-0 inset-y-0 left-0 z-40 w-60 shrink-0 lg:h-screen bg-brand-sidebar border-r border-border flex flex-col justify-between transition-transform duration-surface-enter -translate-x-full lg:translate-x-0 overflow-y-auto">
        <div class="flex flex-col">
          <div class="h-14 px-gutter-lg border-b border-border flex items-center justify-between gap-gutter-sm shrink-0">
            <a href="/#home" class="flex items-center gap-gutter-sm">
              <img src="/static/images/msa-logo-hd.png" alt="MSA Logo" class="w-9 h-9 rounded-sm object-cover border border-primary/40 bg-brand-canvas shrink-0">
              <div class="flex flex-col">
                <span class="font-title text-title-md text-on-surface leading-none">MSA</span>
                <span class="font-mono text-mono-sm text-on-surface-muted">Mobile Security Agent</span>
              </div>
            </a>
            <button type="button" onclick="window.__toggleDocSidebar()" aria-label="Close navigation" class="lg:hidden text-on-surface-muted hover:text-on-surface">
              <span class="material-symbols-outlined text-headline-md" aria-hidden="true">close</span>
            </button>
          </div>
          <nav aria-label="Workspace Navigation" class="p-gutter-sm flex flex-col gap-gutter-xs">
            <a href="/#home" class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="material-symbols-outlined text-headline-md">home</span><span>Home</span>
            </a>
            <a href="/?view=scanner" class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="material-symbols-outlined text-headline-md">upload_file</span><span>Scan App</span>
            </a>
            <a href="/#overview" class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="material-symbols-outlined text-headline-md">dashboard</span><span>Dashboard</span>
            </a>
            <a href="/#pipeline" class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="material-symbols-outlined text-headline-md">account_tree</span><span>Scan Progress</span>
            </a>
            <a href="/#findings" class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="material-symbols-outlined text-headline-md">bug_report</span><span>Security Findings</span>
            </a>
            <a href="/#auditor" class="flex items-center justify-between gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="flex items-center gap-gutter-md"><span class="material-symbols-outlined text-secondary text-headline-md">psychology</span><span>AI Assistant</span></span>
              <span class="font-mono text-mono-sm text-on-secondary-container bg-secondary-container px-gutter-xs rounded-xs">AI</span>
            </a>
            <a href="/#frida" class="flex items-center justify-between gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="flex items-center gap-gutter-md"><span class="material-symbols-outlined text-primary text-headline-md">phonelink</span><span>Live Frida Lab</span></span>
              <span class="font-mono text-mono-sm text-on-surface-muted bg-surface-elevated border border-border px-gutter-xs rounded-xs">EMU</span>
            </a>
            <a href="/#reports" class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="material-symbols-outlined text-headline-md">description</span><span>Reports &amp; History</span>
            </a>
            <a href="/#knowledge" class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm text-on-surface-muted hover:text-on-surface hover:bg-surface-hover font-label text-label-lg transition-colors">
              <span class="material-symbols-outlined text-headline-md">menu_book</span><span>Security Guide</span>
            </a>
            <div class="my-2 border-t border-border"></div>
            <span class="px-gutter-md py-1 font-mono text-mono-sm text-on-surface-subtle uppercase">Learn More</span>
            ${[
              { key: 'how-it-works', href: '/how-it-works.html', icon: 'schema', label: 'How It Works' },
              { key: 'docs', href: '/docs.html', icon: 'article', label: 'Docs & Benchmarks' },
              { key: 'features', href: '/features.html', icon: 'auto_awesome', label: 'Capabilities' },
              { key: 'about', href: '/about.html', icon: 'info', label: 'About MSA' }
            ].map(item => `
              <a href="${item.href}" ${item.key === activePage ? 'aria-current="page"' : ''} class="flex items-center gap-gutter-md px-gutter-md py-gutter-sm rounded-sm font-label text-label-lg transition-colors ${item.key === activePage ? 'bg-primary-container/60 text-on-primary-container border border-primary/30' : 'text-on-surface-muted hover:text-on-surface hover:bg-surface-hover'}">
                <span class="material-symbols-outlined text-headline-md">${item.icon}</span><span>${item.label}</span>
              </a>
            `).join('')}
          </nav>
        </div>
        <div class="p-gutter-md border-t border-border bg-surface-secondary">
          <div class="bg-surface-elevated border border-border rounded p-gutter-sm flex flex-col gap-gutter-xs">
            <div class="flex items-center justify-between">
              <span class="text-label-sm text-on-surface-muted flex items-center gap-1"><span class="material-symbols-outlined text-low text-title-md">lock</span><span>Private AI</span></span>
              <span id="doc-llm-status" class="font-mono text-mono-sm text-on-low-container">CONNECTING</span>
            </div>
            <span id="doc-llm-model" class="font-mono text-mono-sm text-on-surface truncate">Runs 100% Locally</span>
          </div>
        </div>
      </aside>`;

    const topBarHtml = `
      <header class="sticky top-0 z-20 h-14 bg-surface-secondary border-b border-border px-gutter-lg lg:px-gutter-xl flex items-center justify-between gap-gutter-md">
        <div class="flex items-center gap-gutter-md">
          <button type="button" onclick="window.__toggleDocSidebar()" aria-label="Open navigation" class="lg:hidden inline-flex items-center justify-center w-8 h-8 rounded-sm bg-surface-elevated border border-border text-on-surface">
            <span class="material-symbols-outlined text-headline-md">menu</span>
          </button>
          <span class="font-mono text-mono-sm text-on-surface-muted">MSA · Mobile Security Agent · Documentation</span>
        </div>
        <div class="flex items-center gap-gutter-sm">
          <a href="/?view=scanner" class="inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded-sm bg-primary text-on-primary font-label text-label-lg hover:bg-on-primary-container transition-colors">
            <span class="material-symbols-outlined text-title-md">upload_file</span>
            <span>Scan an App</span>
          </a>
        </div>
      </header>`;

    return { sidebarHtml, topBarHtml };
  }

  window.__toggleDocSidebar = function () {
    const sb = document.getElementById('app-sidebar');
    const bd = document.getElementById('sidebar-backdrop');
    if (!sb || !bd) return;
    const closed = sb.classList.contains('-translate-x-full');
    if (closed) { sb.classList.remove('-translate-x-full'); bd.hidden = false; }
    else { sb.classList.add('-translate-x-full'); bd.hidden = true; }
  };

  window.mountStitchDocShell = async function (activePage) {
    const target = document.getElementById('doc-shell-root');
    if (!target) return;
    const { sidebarHtml, topBarHtml } = buildShell(activePage);
    const contentHtml = target.innerHTML;
    target.className = 'min-h-screen flex flex-col lg:flex-row';
    target.innerHTML = `${sidebarHtml}<div class="flex-1 flex flex-col min-w-0">${topBarHtml}<main class="flex-1 p-gutter-lg lg:p-gutter-xl max-w-[1400px] w-full mx-auto flex flex-col gap-gutter-xl">${contentHtml}</main></div>`;

    try {
      let apiBase = '';
      try {
        apiBase = (localStorage.getItem('msa_api_base') || '').trim().replace(/\/+$/, '');
      } catch { /* ignore */ }
      const res = await fetch(`${apiBase}/api/health`);
      if (res.ok) {
        const d = await res.json();
        const st = document.getElementById('doc-llm-status');
        const md = document.getElementById('doc-llm-model');
        if (st) { st.textContent = 'ONLINE'; st.className = 'font-mono text-mono-sm text-low'; }
        if (md) md.textContent = `${(d.llm_provider || 'ollama').toUpperCase()} · ${d.llm_model || 'qwen2.5-coder'}`;
      }
    } catch { /* ignore when static */ }
  };
})();
