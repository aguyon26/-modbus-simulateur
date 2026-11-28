"""Application Android (Kivy) : embarque le simulateur Modbus TCP.

L'application demarre le serveur mono-fichier (proxy, sniffer, rejeu,
tableau de bord web) dans un thread, puis affiche un ecran simple avec
un bouton qui ouvre le tableau de bord dans le navigateur du telephone.
"""

import threading

import modbus_sim

from kivy.app import App
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label

DASHBOARD_PORT = 8080
DASHBOARD_URL = f"http://127.0.0.1:{DASHBOARD_PORT}"

SERVER_ERROR = ("Le serveur n'a pas pu demarrer.\n"
                "Le port %d est peut-etre deja utilise." % DASHBOARD_PORT)


def open_dashboard(url):
    try:
        from jnius import autoclass
        Intent = autoclass("android.content.Intent")
        Uri = autoclass("android.net.Uri")
        PythonActivity = autoclass("org.kivy.android.PythonActivity")
        intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        PythonActivity.mActivity.startActivity(intent)
        return
    except ImportError:
        pass
    import webbrowser
    webbrowser.open(url)


class SimulatorApp(App):
    title = "Simulateur Modbus TCP"

    def build(self):
        self.server_started = False
        threading.Thread(target=self._start_server, daemon=True).start()
        layout = BoxLayout(orientation="vertical", padding=24, spacing=16)
        self.status = Label(
            text="Demarrage du serveur Modbus...\n\n"
                 "Capture proxy : port 5020\n"
                 "Capture reseau : privileges root requis\n"
                 "Rejeu : port 5021",
            halign="center")
        button = Button(text="Ouvrir le tableau de bord",
                        size_hint_y=None, height=60, on_press=self.on_open)
        layout.add_widget(self.status)
        layout.add_widget(button)
        return layout

    def _start_server(self):
        try:
            modbus_sim.main()
        except OSError:
            pass

    def on_open(self, _widget):
        open_dashboard(DASHBOARD_URL)


if __name__ == "__main__":
    SimulatorApp().run()
