import React, { useMemo, useState } from 'react';
import { geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import world from 'world-atlas/countries-110m.json';
import { compact } from '../lib/format';
import { SEQUENTIAL } from './charts';
import { Table } from './ui';

// ISO 3166-1 alpha-2 → numeric (world-atlas feature ids).
const ISO2NUM: Record<string, string> = {
  AF: '004', AL: '008', DZ: '012', AO: '024', AR: '032', AM: '051', AU: '036', AT: '040', AZ: '031', BS: '044', BD: '050', BY: '112',
  BE: '056', BZ: '084', BJ: '204', BT: '064', BO: '068', BA: '070', BW: '072', BR: '076', BN: '096', BG: '100', BF: '854', BI: '108',
  KH: '116', CM: '120', CA: '124', CF: '140', TD: '148', CL: '152', CN: '156', CO: '170', CG: '178', CD: '180', CR: '188', CI: '384',
  HR: '191', CU: '192', CY: '196', CZ: '203', DK: '208', DJ: '262', DO: '214', EC: '218', EG: '818', SV: '222', GQ: '226', ER: '232',
  EE: '233', ET: '231', FJ: '242', FI: '246', FR: '250', GA: '266', GM: '270', GE: '268', DE: '276', GH: '288', GR: '300', GL: '304',
  GT: '320', GN: '324', GW: '624', GY: '328', HT: '332', HN: '340', HU: '348', IS: '352', IN: '356', ID: '360', IR: '364', IQ: '368',
  IE: '372', IL: '376', IT: '380', JM: '388', JP: '392', JO: '400', KZ: '398', KE: '404', KP: '408', KR: '410', KW: '414', KG: '417',
  LA: '418', LV: '428', LB: '422', LS: '426', LR: '430', LY: '434', LT: '440', LU: '442', MK: '807', MG: '450', MW: '454', MY: '458',
  ML: '466', MR: '478', MX: '484', MD: '498', MN: '496', ME: '499', MA: '504', MZ: '508', MM: '104', NA: '516', NP: '524', NL: '528',
  NZ: '554', NI: '558', NE: '562', NG: '566', NO: '578', OM: '512', PK: '586', PA: '591', PG: '598', PY: '600', PE: '604', PH: '608',
  PL: '616', PT: '620', PR: '630', QA: '634', RO: '642', RU: '643', RW: '646', SA: '682', SN: '686', RS: '688', SL: '694', SK: '703',
  SI: '705', SB: '090', SO: '706', ZA: '710', SS: '728', ES: '724', LK: '144', SD: '729', SR: '740', SZ: '748', SE: '752', CH: '756',
  SY: '760', TW: '158', TJ: '762', TZ: '834', TH: '764', TL: '626', TG: '768', TT: '780', TN: '788', TR: '792', TM: '795', UG: '800',
  UA: '804', AE: '784', GB: '826', US: '840', UY: '858', UZ: '860', VU: '548', VE: '862', VN: '704', YE: '887', ZM: '894', ZW: '716',
  SG: '702', HK: '344', SC: '690',
};

type Feat = { id?: string; properties: { name: string }; type: string; geometry: any };

const W = 900;
const H = 440;

/** Choropleth of a count by country. With onPick, countries that have data
 *  open on click (or Enter), and so do table rows. */
export default function WorldMap({ rows, label = 'connections', height = 300, onPick }: {
  rows: { code: string; value: number }[]; label?: string; height?: number; onPick?: (code: string, name: string) => void;
}) {
  const feats = useMemo(() => {
    const fc = feature(world as any, (world as any).objects.countries) as any;
    return fc.features as Feat[];
  }, []);
  const path = useMemo(() => {
    const proj = geoNaturalEarth1().fitExtent([[4, 4], [W - 4, H - 4]], { type: 'Sphere' } as any);
    return geoPath(proj);
  }, []);
  const byNum = useMemo(() => {
    const m = new Map<string, { code: string; value: number }>();
    for (const r of rows) {
      const n = ISO2NUM[r.code?.toUpperCase()];
      if (n) m.set(n, r);
    }
    return m;
  }, [rows]);
  const max = Math.max(1, ...rows.map((r) => r.value));
  const color = (v: number) => {
    // log scale keeps a few huge countries from flattening the rest
    const t = Math.log1p(v) / Math.log1p(max);
    return SEQUENTIAL[Math.min(SEQUENTIAL.length - 1, Math.floor(t * (SEQUENTIAL.length - 0.001)))];
  };
  const [hover, setHover] = useState<{ name: string; value: number; x: number; y: number } | null>(null);
  const [view, setView] = useState<'map' | 'table'>('map');
  const names = useMemo(() => new Map(feats.map((f) => [f.id, f.properties.name])), [feats]);
  const tableRows = [...rows].sort((a, b) => b.value - a.value).map((r) => ({ ...r, name: names.get(ISO2NUM[r.code]) ?? r.code }));

  return (
    <div className="relative">
      <div className="flex justify-end gap-0.5 text-[12px] -mt-1 mb-1">
        <button aria-pressed={view === 'map'} onClick={() => setView('map')} className={`px-1.5 py-0.5 rounded ${view === 'map' ? 'bg-console text-ink' : 'text-ink-3 hover:text-ink'}`}>Map</button>
        <button aria-pressed={view === 'table'} onClick={() => setView('table')} className={`px-1.5 py-0.5 rounded ${view === 'table' ? 'bg-console text-ink' : 'text-ink-3 hover:text-ink'}`}>Table</button>
      </div>
      {view === 'table' ? (
        <div style={{ maxHeight: height }} className="overflow-y-auto scroll-thin">
          <Table dense onRow={onPick ? (r) => onPick(r.code, r.name) : undefined}
            cols={[{ key: 'name', label: 'Country' }, { key: 'code', label: 'Code' }, { key: 'value', label: label, align: 'right', render: (r) => compact(r.value) }]} rows={tableRows} />
        </div>
      ) : (
        <>
          <svg viewBox={`0 0 ${W} ${H}`} style={{ height, width: '100%' }} role="img" aria-label={`World map of ${label} by country`}
            onMouseLeave={() => setHover(null)}>
            <path d={path({ type: 'Sphere' } as any) ?? ''} fill="#0d141f" stroke="#24304a" strokeWidth={1} />
            {feats.map((f, i) => {
              const r = byNum.get(f.id ?? '');
              const pick = r && onPick ? () => onPick(r.code.toUpperCase(), f.properties.name) : undefined;
              return (
                <path key={i} d={path(f as any) ?? ''} fill={r ? color(r.value) : '#1a2435'} stroke="#111925" strokeWidth={0.6}
                  className={pick ? 'cursor-pointer hover:stroke-sky focus:outline-none focus-visible:stroke-sky' : undefined}
                  {...(pick ? { role: 'button', tabIndex: 0, 'aria-label': `${f.properties.name}: ${compact(r!.value)} ${label}. Show details`,
                    onClick: pick, onKeyDown: (e: React.KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } } } : {})}
                  onMouseMove={(e) => {
                    const box = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect();
                    setHover({ name: f.properties.name, value: r?.value ?? 0, x: e.clientX - box.left, y: e.clientY - box.top });
                  }}>
                  <title>{`${f.properties.name}: ${r ? compact(r.value) : 0} ${label}`}</title>
                </path>
              );
            })}
          </svg>
          {hover && (
            <div className="pointer-events-none absolute rounded border border-line-strong bg-console px-2.5 py-1.5 text-[12.5px] shadow-xl shadow-black/40"
              style={{ left: Math.min(hover.x + 12, 640), top: hover.y + 12 }}>
              <span className="font-semibold tnum">{compact(hover.value)}</span> <span className="text-ink-2">{label}</span>
              <div className="text-ink-2">{hover.name}</div>
              {onPick && hover.value > 0 && <div className="text-ink-3">Click for details</div>}
            </div>
          )}
          <div className="flex items-center gap-2 mt-1 text-[12px] text-ink-2" aria-hidden>
            <span>Fewer</span>
            <div className="flex gap-[2px]">{SEQUENTIAL.map((c) => <span key={c} className="w-6 h-2 rounded-[1px]" style={{ background: c }} />)}</div>
            <span>More {label}</span>
            <span className="ml-auto">Peak {compact(max)}</span>
          </div>
        </>
      )}
    </div>
  );
}
