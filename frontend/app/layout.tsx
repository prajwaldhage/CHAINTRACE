import "./style.css";
import "./map.css";
export const metadata = {
  title: "ChainTrace · Release security",
  description: "Local dependency and release evidence workspace",
};
export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
