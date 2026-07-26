import { renderHook } from '@testing-library/react';
import usePageTitle from '../hooks/usePageTitle';

describe('usePageTitle', () => {
  const originalTitle = document.title;

  afterEach(() => {
    document.title = originalTitle;
  });

  test('sets title with suffix', () => {
    renderHook(() => usePageTitle('Dashboard'));
    expect(document.title).toBe('Dashboard — Multi-Cloud MDS');
  });

  test('sets default title when no argument', () => {
    renderHook(() => usePageTitle());
    expect(document.title).toBe('Multi-Cloud MDS');
  });

  test('sets default title for empty string', () => {
    renderHook(() => usePageTitle(''));
    expect(document.title).toBe('Multi-Cloud MDS');
  });

  test('updates title when value changes', () => {
    const { rerender } = renderHook(({ title }) => usePageTitle(title), {
      initialProps: { title: 'Scans' },
    });
    expect(document.title).toBe('Scans — Multi-Cloud MDS');

    rerender({ title: 'Findings' });
    expect(document.title).toBe('Findings — Multi-Cloud MDS');
  });
});
