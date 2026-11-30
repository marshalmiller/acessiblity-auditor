let currentView = 'edit';
let accessibilityIssues = [];

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
  document.getElementById('check-accessibility').addEventListener('click', checkAccessibility);
  document.querySelectorAll('button[data-view]').forEach(button => {
    button.addEventListener('click', () => toggleView(button.dataset.view));
  });
  document.getElementById('copy-markdown').addEventListener('click', copyMarkdown);
  document.getElementById('download-markdown').addEventListener('click', downloadMarkdown);
  updatePreview();
  checkAccessibility();
});

function toggleView(view) {
  currentView = view;
  const editorView = document.getElementById('editor-view');
  const previewView = document.getElementById('preview-view');
  
  if (view === 'edit') {
    editorView.style.display = 'block';
    editorView.style.width = '100%';
    previewView.style.display = 'none';
  } else if (view === 'preview') {
    editorView.style.display = 'none';
    previewView.style.display = 'block';
    previewView.style.width = '100%';
    updatePreview();
  } else if (view === 'split') {
    editorView.style.display = 'block';
    editorView.style.width = '50%';
    previewView.style.display = 'block';
    previewView.style.width = '50%';
    updatePreview();
  }
}

function updatePreview() {
  const markdown = document.getElementById('markdown-editor').value;
  const preview = document.getElementById('markdown-preview');
  
  try {
    // Configure marked for better accessibility
    marked.setOptions({
      breaks: true,
      gfm: true,
      headerIds: true,
      mangle: false
    });
    
    preview.innerHTML = DOMPurify.sanitize(marked.parse(markdown));
  } catch (e) {
    preview.textContent = 'Error rendering Markdown: ' + e.message;
  }
}

// Auto-update preview on edit
document.getElementById('markdown-editor').addEventListener('input', function() {
  if (currentView === 'split' || currentView === 'preview') {
    updatePreview();
  }
});

function checkAccessibility() {
  const markdown = document.getElementById('markdown-editor').value;
  accessibilityIssues = [];
  
  // Check 1: Images without alt text
  const imagesWithoutAlt = markdown.match(/!\[\s*\]\([^)]+\)/g);
  if (imagesWithoutAlt) {
    accessibilityIssues.push({
      severity: 'error',
      type: 'Missing Alt Text',
      message: `Found ${imagesWithoutAlt.length} image(s) without alt text.`,
      details: 'All images must have descriptive alt text: ![Description here](image.jpg)',
      matches: imagesWithoutAlt.length
    });
  }
  
  // Check 2: Non-descriptive link text
  const nonDescriptiveLinks = markdown.match(/\[(here|click here|read more|link|this)\]\([^)]+\)/gi);
  if (nonDescriptiveLinks) {
    accessibilityIssues.push({
      severity: 'warning',
      type: 'Non-Descriptive Links',
      message: `Found ${nonDescriptiveLinks.length} link(s) with non-descriptive text.`,
      details: 'Link text should describe the destination, not use generic terms like "click here".',
      matches: nonDescriptiveLinks.length
    });
  }
  
  // Check 3: Missing heading hierarchy
  const headings = markdown.match(/^#{1,6}\s+.+$/gm) || [];
  if (headings.length > 0) {
    let prevLevel = 0;
    let hasSkipped = false;
    headings.forEach(heading => {
      const level = heading.match(/^#+/)[0].length;
      if (level - prevLevel > 1) {
        hasSkipped = true;
      }
      prevLevel = level;
    });
    
    if (hasSkipped) {
      accessibilityIssues.push({
        severity: 'warning',
        type: 'Heading Hierarchy',
        message: 'Heading levels may be skipped (e.g., H1 to H3).',
        details: 'Use proper heading hierarchy: H1, then H2, then H3, etc.',
        matches: 1
      });
    }
  }
  
  // Check 4: Missing document title
  const hasH1 = markdown.match(/^#\s+.+$/m);
  if (!hasH1) {
    accessibilityIssues.push({
      severity: 'info',
      type: 'Document Title',
      message: 'No H1 heading found in document.',
      details: 'Documents should start with a single H1 heading as the main title.',
      matches: 1
    });
  }
  
  // Check 5: Very long alt text
  const longAlt = markdown.match(/!\[(.{150,})\]/g);
  if (longAlt) {
    accessibilityIssues.push({
      severity: 'info',
      type: 'Long Alt Text',
      message: `Found ${longAlt.length} image(s) with very long alt text.`,
      details: 'Alt text should be concise (under 150 characters). Use long descriptions separately if needed.',
      matches: longAlt.length
    });
  }
  
  // Check 6: Raw URLs instead of linked text
  const rawUrls = markdown.match(/(?<!\[|\()(https?:\/\/[^\s\)]+)(?!\))/g);
  if (rawUrls) {
    const notInCodeBlocks = rawUrls.filter(url => {
      // Basic check to exclude URLs in code blocks
      return true; // Could be improved
    });
    if (notInCodeBlocks.length > 0) {
      accessibilityIssues.push({
        severity: 'info',
        type: 'Raw URLs',
        message: `Found ${notInCodeBlocks.length} raw URL(s) in text.`,
        details: 'Consider using descriptive link text: [Description](url) instead of bare URLs.',
        matches: notInCodeBlocks.length
      });
    }
  }
  
  displayAccessibilityIssues();
}

function displayAccessibilityIssues() {
  const panel = document.getElementById('accessibility-issues');
  const list = document.getElementById('issues-list');
  
  if (accessibilityIssues.length === 0) {
    list.innerHTML = '<div class="issue-item issue-success"><strong>✓ No accessibility issues found!</strong><p>Your Markdown follows accessibility best practices.</p></div>';
    panel.style.display = 'block';
    return;
  }
  
  let html = '';
  accessibilityIssues.forEach(issue => {
    const severityClass = `issue-${issue.severity}`;
    const icon = issue.severity === 'error' ? '❌' : issue.severity === 'warning' ? '⚠️' : 'ℹ️';
    html += `
      <div class="issue-item ${severityClass}">
        <div class="issue-header">
          <span class="issue-icon" aria-hidden="true">${icon}</span>
          <strong>${issue.type}</strong>
          <span class="issue-count">${issue.matches} found</span>
        </div>
        <p class="issue-message">${issue.message}</p>
        <p class="issue-details">${issue.details}</p>
      </div>
    `;
  });
  
  list.innerHTML = html;
  panel.style.display = 'block';
}

function copyMarkdown(event) {
  const content = document.getElementById('markdown-editor').value;
  const btn = event.currentTarget;
  navigator.clipboard.writeText(content).then(() => {
    const originalText = btn.innerHTML;
    btn.innerHTML = '<span aria-hidden="true">✓</span> Copied!';
    setTimeout(() => {
      btn.innerHTML = originalText;
    }, 2000);
  }).catch(err => {
    alert('Failed to copy: ' + err);
  });
}

function downloadMarkdown() {
  const content = document.getElementById('markdown-editor').value;
  const url = document.getElementById('markdown-source').getAttribute('href');
  const filename = url.replace(/https?:\/\//, '').replace(/[^a-z0-9]/gi, '_') + '.md';
  
  const blob = new Blob([content], { type: 'text/markdown' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}
