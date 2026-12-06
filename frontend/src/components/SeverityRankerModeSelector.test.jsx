import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import SeverityRankerModeSelector, { SeverityRankerModeBadge } from './SeverityRankerModeSelector.jsx';

function radios(html) {
  return [...html.matchAll(/<input[^>]*type="radio"[^>]*>/g)].map((match) => match[0]);
}

describe('SeverityRankerModeSelector', () => {
  it('renders both modes as a radio group with a short explanation', () => {
    const html = renderToStaticMarkup(
      createElement(SeverityRankerModeSelector, { value: 'neutral', onChange: () => {}, hint: 'Pick a mode.' })
    );

    expect(html).toContain('<fieldset');
    expect(html).toContain('RANKING MODE');
    expect(html).toContain('Bug bounty');
    expect(html).toContain('Neutral');
    expect(html).toContain('estimated reward ranges');
    expect(html).toContain('missing controls, insecure configurations, and vulnerable components on one scale');
    expect(html).toContain('Pick a mode.');
    const inputs = radios(html);
    expect(inputs).toHaveLength(2);
    expect(inputs[0]).toContain('value="bug_bounty"');
    expect(inputs[0]).not.toContain('checked');
    expect(inputs[1]).toContain('value="neutral"');
    expect(inputs[1]).toContain('checked');
  });

  it('defaults unknown values to bug bounty and can be disabled', () => {
    const html = renderToStaticMarkup(
      createElement(SeverityRankerModeSelector, { value: undefined, onChange: () => {}, disabled: true })
    );

    const inputs = radios(html);
    expect(inputs[0]).toContain('checked');
    expect(inputs.every((input) => input.includes('disabled'))).toBe(true);
  });

  it('labels ranker cards with their mode', () => {
    expect(renderToStaticMarkup(createElement(SeverityRankerModeBadge, { mode: 'neutral' }))).toContain('neutral');
    expect(renderToStaticMarkup(createElement(SeverityRankerModeBadge, {}))).toContain('bug bounty');
  });
});
