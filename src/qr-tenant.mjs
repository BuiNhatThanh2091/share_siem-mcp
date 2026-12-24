export function qrTenant(origin) {
  if (!origin) return 'aeon';
  const canonical = new URL(origin).origin;
  if (canonical === 'https://qradar-aeon.your-domain.example.com') return 'aeon';
  if (canonical === 'https://qradar-vdsc.your-domain.example.com') return 'vdsc';
  return canonical;
}
