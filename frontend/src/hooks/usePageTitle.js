import { useEffect } from 'react';

export default function usePageTitle(title) {
  useEffect(() => {
    document.title = title ? `${title} — Multi-Cloud MDS` : 'Multi-Cloud MDS';
  }, [title]);
}
