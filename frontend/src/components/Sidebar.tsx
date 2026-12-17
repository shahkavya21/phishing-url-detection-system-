"use client";

export type NavTab = "overview" | "new-scan" | "batch" | "history" | "about";

const NAV_ITEMS: { id: NavTab; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "new-scan", label: "New scan" },
  { id: "batch", label: "Batch scan" },
  { id: "history", label: "Scan history" },
  { id: "about", label: "About" },
];

export function Sidebar({
  activeTab,
  onSelect,
}: {
  activeTab: NavTab;
  onSelect: (tab: NavTab) => void;
}) {
  return (
    <aside className="w-full shrink-0 bg-slate-950 text-slate-100 md:min-h-screen md:w-60">
      <div className="border-b border-slate-800 px-6 py-5">
        <div className="text-sm font-bold tracking-wider text-white">
          LINKCHECK
        </div>
        <div className="mt-0.5 text-[11px] font-medium tracking-wide text-slate-400">
          URL SECURITY TOOL
        </div>
      </div>

      <nav
        aria-label="Primary navigation"
        className="flex flex-row gap-1 overflow-x-auto px-3 py-3 md:flex-col md:px-4 md:py-5"
      >
        {NAV_ITEMS.map((item) => {
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              className={`whitespace-nowrap rounded-md px-3 py-2 text-left text-sm font-medium transition focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 ${
                isActive
                  ? "bg-slate-800 text-white"
                  : "text-slate-300 hover:bg-slate-900 hover:text-white"
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </nav>
    </aside>
  );
}
