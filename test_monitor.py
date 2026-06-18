"""
=============================================================================
  TEST SUITE — Process Monitor Pro
=============================================================================
  Simula comportamentos (arquivos, rede, CPU, memória, filhos) para testar
  o monitor em tempo real.

  COMO USAR:
    1. Descubra o nome deste processo:
         python test_monitor.py --name

    2. Em outro terminal, inicie o monitor com esse nome:
         python main.py --autostart --process <nome>
         (ex: python main.py --autostart --process python3.12)

    3. Volte aqui e execute os testes:
         python test_monitor.py --start        # todos os testes
         python test_monitor.py --start --fast # sem pausa entre testes
         python test_monitor.py --test cpu     # teste especifico
         python test_monitor.py --list         # listar testes

  INTEGRACAO AUTOMATICA:
    Se o monitor estiver em http://localhost:8888, o script tenta se
    registrar automaticamente como alvo via API ao usar --start.
=============================================================================
"""

import os
import sys
import time
import socket
import threading
import tempfile
import platform
import json
import argparse
import urllib.request
import urllib.error
from datetime import datetime

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


# ─────────────────────────────────────────────────
#  CORES ANSI
# ─────────────────────────────────────────────────

RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
GRAY   = "\033[90m"


def c(text: str, color: str) -> str:
    if sys.stdout.isatty():
        return color + str(text) + RESET
    return str(text)


def hr(char: str = "─", width: int = 62) -> str:
    return c(char * width, GRAY)


# ─────────────────────────────────────────────────
#  INFORMACOES DO PROCESSO
# ─────────────────────────────────────────────────

def get_self_info() -> dict:
    """Retorna informacoes sobre o processo Python atual."""
    exe = sys.executable or "python"
    return {
        "pid":            os.getpid(),
        "exe_path":       exe,
        "exe_name":       os.path.basename(exe),
        "platform":       platform.system(),
        "python_version": platform.python_version(),
        "script":         os.path.basename(__file__),
    }


def print_self_info():
    """Exibe o nome do executavel e instrucoes de uso."""
    info = get_self_info()
    print()
    print(hr("═"))
    print(c("  NOME DO EXECUTAVEL PARA O MONITOR", BOLD + WHITE))
    print(hr("═"))
    print()
    print(f"  {c('Nome do executavel :', GRAY)} {c(info['exe_name'], BOLD + CYAN)}")
    print(f"  {c('PID atual          :', GRAY)} {c(info['pid'], YELLOW)}")
    print(f"  {c('Caminho completo   :', GRAY)} {c(info['exe_path'], DIM)}")
    print(f"  {c('Python             :', GRAY)} {info['python_version']}")
    print(f"  {c('Sistema            :', GRAY)} {info['platform']}")
    print()
    print(hr())
    print(c("  INSTRUCOES:", BOLD + WHITE))
    print(hr())
    print()
    print(f"  {c('Passo 1:', YELLOW + BOLD)} Copie o nome acima:")
    print(f"           {c(info['exe_name'], BOLD + CYAN)}")
    print()
    print(f"  {c('Passo 2:', YELLOW + BOLD)} Cole no campo 'Alvo' da interface web:")
    print(f"           {c('http://localhost:8888', BLUE)}")
    print(f"           {c('Ou inicie via terminal:', GRAY)}")
    print(f"           python main.py --autostart --process {c(info['exe_name'], CYAN)}")
    print()
    print(f"  {c('Passo 3:', YELLOW + BOLD)} Execute os testes:")
    print(f"           python test_monitor.py {c('--start', CYAN)}")
    print()
    print(hr("═"))
    print()


def try_register(monitor_url: str) -> bool:
    """Tenta registrar este processo como alvo no monitor via API REST."""
    info = get_self_info()
    payload = json.dumps({"process": info["exe_name"]}).encode("utf-8")
    try:
        req = urllib.request.Request(
            f"{monitor_url}/api/set_target",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            data = json.loads(resp.read().decode())
            if data.get("status") == "ok":
                print(c(f"  [AUTO] Monitor configurado para: {data['target']}", GREEN))
                return True
    except Exception:
        pass
    return False


def try_start_monitor(monitor_url: str) -> bool:
    """Tenta iniciar o monitoramento no monitor via API."""
    info = get_self_info()
    payload = json.dumps({"process": info["exe_name"]}).encode("utf-8")
    try:
        req = urllib.request.Request(
            f"{monitor_url}/api/start",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            data = json.loads(resp.read().decode())
            status = data.get("status", "")
            if status in ("started", "already_running"):
                print(c(f"  [AUTO] Monitoramento iniciado para: {info['exe_name']}", GREEN))
                return True
    except Exception:
        pass
    return False


# ─────────────────────────────────────────────────
#  RESULTADO DE TESTE
# ─────────────────────────────────────────────────

class TestResult:
    def __init__(self, name: str):
        self.name     = name
        self.passed   = False
        self.message  = ""
        self.duration = 0.0

    def ok(self, msg: str = "") -> "TestResult":
        self.passed  = True
        self.message = msg or "OK"
        return self

    def fail(self, msg: str = "") -> "TestResult":
        self.passed  = False
        self.message = msg or "Falhou"
        return self


def print_result(r: TestResult, index: int, total: int):
    icon  = c("  PASSOU", GREEN + BOLD) if r.passed else c("  FALHOU", RED + BOLD)
    num   = c(f"[{index:02d}/{total:02d}]", GRAY)
    dur   = c(f"  {r.duration:.2f}s", GRAY)
    print(f"  {num} {r.name:<40} {icon}{dur}")
    if r.message:
        prefix = c("         ->", GRAY)
        print(f"{prefix} {c(r.message, GRAY)}")


# ─────────────────────────────────────────────────
#  TESTES
# ─────────────────────────────────────────────────

def test_basic_file_access() -> TestResult:
    """Cria, escreve e remove um arquivo temporario."""
    r = TestResult("Acesso a Arquivo Temporario")
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("Process Monitor Pro — arquivo de teste\n")
            f.write(f"Timestamp: {datetime.now().isoformat()}\n")
            path = f.name
        time.sleep(0.3)
        with open(path) as f:
            _ = f.read()
        os.unlink(path)
        r.ok(f"Arquivo criado e removido: {os.path.basename(path)}")
    except Exception as e:
        r.fail(str(e))
    return r


def test_multiple_file_reads() -> TestResult:
    """Le e remove 5 arquivos de log temporarios."""
    r = TestResult("Leitura de Multiplos Arquivos")
    try:
        paths = []
        for i in range(5):
            with tempfile.NamedTemporaryFile(mode="w", suffix=f"_log{i}.log", delete=False) as f:
                f.write(f"Entrada de log #{i}\n" * 80)
                paths.append(f.name)
            time.sleep(0.08)
        for p in paths:
            with open(p) as f:
                _ = f.read(256)
            os.unlink(p)
        r.ok(f"{len(paths)} arquivos criados e removidos")
    except Exception as e:
        r.fail(str(e))
    return r


def test_network_tcp() -> TestResult:
    """Abre conexao TCP para DNS publico (8.8.8.8:53)."""
    r = TestResult("Conexao TCP — DNS Publico")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect(("8.8.8.8", 53))
        peer = s.getpeername()
        s.close()
        r.ok(f"Conectado a {peer[0]}:{peer[1]}")
    except socket.timeout:
        r.fail("Timeout na conexao")
    except Exception as e:
        r.fail(str(e))
    return r


def test_dns_resolution() -> TestResult:
    """Resolve multiplos hostnames via DNS."""
    r = TestResult("Resolucao DNS")
    try:
        hosts    = ["google.com", "github.com", "cloudflare.com"]
        resolved = [f"{h}={socket.gethostbyname(h)}" for h in hosts]
        r.ok(", ".join(resolved))
    except Exception as e:
        r.fail(str(e))
    return r


def test_concurrent_connections() -> TestResult:
    """Abre 3 conexoes TCP simultaneas."""
    r    = TestResult("Conexoes Concorrentes (3x)")
    ok   = []
    lock = threading.Lock()

    def connect(host: str, port: int):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((host, port))
            with lock:
                ok.append(f"{host}:{port}")
            time.sleep(0.4)
            s.close()
        except Exception:
            pass

    targets = [("8.8.8.8", 53), ("1.1.1.1", 53), ("9.9.9.9", 53)]
    threads = [threading.Thread(target=connect, args=t) for t in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    if ok:
        r.ok(f"{len(ok)}/{len(targets)} conexoes bem-sucedidas")
    else:
        r.fail("Nenhuma conexao estabelecida")
    return r


def test_high_cpu() -> TestResult:
    """Satura a CPU por 3 segundos com calculo intensivo."""
    r     = TestResult("Simulacao CPU Alta (3s)")
    start = time.time()
    try:
        x = 0
        while time.time() - start < 3:
            x += sum(i * i for i in range(8000))
        elapsed = time.time() - start
        r.ok(f"CPU saturada por {elapsed:.1f}s")
    except Exception as e:
        r.fail(str(e))
    return r


def test_large_memory() -> TestResult:
    """Aloca e libera ~60 MB de RAM."""
    r = TestResult("Alocacao de Memoria (60 MB)")
    try:
        size = 60 * 1024 * 1024
        data = bytearray(size)
        for i in range(0, size, 4096):
            data[i] = i % 256
        time.sleep(0.8)
        del data
        r.ok("60 MB alocados e liberados")
    except MemoryError:
        r.fail("Memoria insuficiente")
    except Exception as e:
        r.fail(str(e))
    return r


def test_child_process() -> TestResult:
    """Lanca um subprocesso filho que dorme 2s."""
    r = TestResult("Spawn de Processo Filho")
    try:
        import subprocess
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(2)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.8)
        proc.terminate()
        proc.wait(timeout=3)
        r.ok(f"Filho PID {proc.pid} iniciado e encerrado")
    except Exception as e:
        r.fail(str(e))
    return r


def test_json_write() -> TestResult:
    """Escreve um arquivo JSON com 200 entradas."""
    r = TestResult("Escrita de Arquivo JSON (200 items)")
    try:
        data = {
            "run":    datetime.now().isoformat(),
            "events": [{"id": i, "val": "x" * 80} for i in range(200)],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(data, f, indent=2)
            path = f.name
        size = os.path.getsize(path)
        os.unlink(path)
        r.ok(f"Arquivo de {size // 1024} KB criado e removido")
    except Exception as e:
        r.fail(str(e))
    return r


def test_env_vars() -> TestResult:
    """Le variaveis de ambiente do processo."""
    r = TestResult("Leitura de Variaveis de Ambiente")
    try:
        count = len(os.environ)
        keys  = list(os.environ.keys())[:5]
        r.ok(f"{count} variaveis. Primeiras: {', '.join(keys)}")
    except Exception as e:
        r.fail(str(e))
    return r


def test_rapid_file_writes() -> TestResult:
    """Cria e remove 20 arquivos em sequencia rapida."""
    r = TestResult("Escrita Rapida — 20 Arquivos")
    try:
        for i in range(20):
            with tempfile.NamedTemporaryFile(mode="w", suffix=f"_r{i}.tmp", delete=False) as f:
                f.write(f"rapid {i}\n" * 10)
                p = f.name
            os.unlink(p)
        r.ok("20 arquivos criados e removidos")
    except Exception as e:
        r.fail(str(e))
    return r


# ─────────────────────────────────────────────────
#  LISTA DE TESTES
# ─────────────────────────────────────────────────

ALL_TESTS = [
    test_basic_file_access,
    test_multiple_file_reads,
    test_network_tcp,
    test_dns_resolution,
    test_concurrent_connections,
    test_high_cpu,
    test_large_memory,
    test_child_process,
    test_json_write,
    test_env_vars,
    test_rapid_file_writes,
]


# ─────────────────────────────────────────────────
#  RUNNER
# ─────────────────────────────────────────────────

def print_banner(info: dict):
    print()
    print(hr("═"))
    print(c("  PROCESS MONITOR PRO — Test Suite", BOLD + WHITE))
    print(hr("═"))
    print(f"  {c('Executavel :', GRAY)} {c(info['exe_name'], BOLD + CYAN)}   "
          f"{c('PID:', GRAY)} {c(info['pid'], YELLOW)}   "
          f"{c('Python:', GRAY)} {info['python_version']}")
    print(hr("─"))
    print()


def run_all(delay: float = 1.2, monitor_url: str = "http://localhost:8888"):
    info = get_self_info()
    print_banner(info)

    print(f"  {c('Alvo para o monitor:', GRAY)} {c(info['exe_name'], CYAN)}")
    print()

    # Tenta auto-registrar e iniciar no monitor
    if not try_start_monitor(monitor_url):
        if not try_register(monitor_url):
            print(c(f"  [INFO] Monitor nao encontrado em {monitor_url}.", GRAY))
            print(c(f"         Inicie com:", GRAY))
            print(c(f"         python main.py --autostart --process {info['exe_name']}", YELLOW))
    print()
    print(hr())
    print()

    total   = len(ALL_TESTS)
    results = []

    for i, fn in enumerate(ALL_TESTS, 1):
        t0 = time.time()
        try:
            r = fn()
        except Exception as e:
            r = TestResult(fn.__name__).fail(f"Excecao: {e}")
        r.duration = time.time() - t0
        results.append(r)
        print_result(r, i, total)
        if i < total and delay > 0:
            time.sleep(delay)

    # Sumario
    passed  = sum(1 for r in results if r.passed)
    failed  = len(results) - passed
    total_t = sum(r.duration for r in results)

    print()
    print(hr("═"))
    col = GREEN if failed == 0 else RED
    print(f"  {c(f'Resultado: {passed}/{len(results)} passou', col + BOLD)}  "
          f"{c(f'|  {total_t:.1f}s total', GRAY)}")
    if failed:
        print()
        print(c("  Falhas:", RED))
        for r in results:
            if not r.passed:
                print(f"    {c('x', RED)} {r.name}: {r.message}")
    print(hr("═"))
    print()
    return failed == 0


def run_single(name: str, monitor_url: str = "http://localhost:8888"):
    matches = [t for t in ALL_TESTS if name.lower() in t.__name__.lower()]
    if not matches:
        print(c(f"\n  Nenhum teste encontrado para '{name}'.", RED))
        print(c("  Use --list para ver os testes disponiveis.\n", GRAY))
        return
    total = len(matches)
    print()
    print(hr())
    print(c(f"  Executando {total} teste(s): '{name}'", WHITE + BOLD))
    print(hr())
    print()
    for i, fn in enumerate(matches, 1):
        t0 = time.time()
        try:
            r = fn()
        except Exception as e:
            r = TestResult(fn.__name__).fail(f"Excecao: {e}")
        r.duration = time.time() - t0
        print_result(r, i, total)
    print()


def list_tests():
    print()
    print(hr("═"))
    print(c(f"  Testes disponiveis ({len(ALL_TESTS)} total):", WHITE + BOLD))
    print(hr("═"))
    print()
    for i, fn in enumerate(ALL_TESTS, 1):
        doc = (fn.__doc__ or "").strip().split("\n")[0]
        print(f"  {c(f'{i:02d}.', GRAY)} {c(fn.__name__, CYAN)}")
        print(f"       {c(doc, GRAY)}")
    print()
    print(hr())
    print()


# ─────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Test Suite — Process Monitor Pro",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
exemplos:
  python test_monitor.py --name              mostra o nome para usar no monitor
  python test_monitor.py --start             executa todos os testes
  python test_monitor.py --start --fast      sem pausa entre testes
  python test_monitor.py --test cpu          executa somente o teste de cpu
  python test_monitor.py --list              lista todos os testes
        """,
    )
    parser.add_argument("--name",  "-n", action="store_true",
                        help="Mostrar nome do executavel para usar no monitor")
    parser.add_argument("--start", "-s", action="store_true",
                        help="Executar todos os testes")
    parser.add_argument("--test",  "-t",
                        help="Executar teste especifico por nome parcial")
    parser.add_argument("--list",  "-l", action="store_true",
                        help="Listar todos os testes disponiveis")
    parser.add_argument("--delay", "-d", type=float, default=1.2,
                        help="Pausa entre testes em segundos (padrao: 1.2)")
    parser.add_argument("--fast",  "-f", action="store_true",
                        help="Sem pausa entre testes")
    parser.add_argument("--monitor-url", default="http://localhost:8888",
                        help="URL do monitor (padrao: http://localhost:8888)")
    args = parser.parse_args()

    if args.name:
        print_self_info()

    elif args.list:
        list_tests()

    elif args.test:
        run_single(args.test, args.monitor_url)

    elif args.start:
        delay   = 0.0 if args.fast else args.delay
        success = run_all(delay=delay, monitor_url=args.monitor_url)
        sys.exit(0 if success else 1)

    else:
        # Sem argumentos: mostra banner com instrucoes
        info = get_self_info()
        print_banner(info)
        print(f"  {c('Nome do executavel :', GRAY)} {c(info['exe_name'], BOLD + CYAN)}")
        print(f"  {c('PID atual          :', GRAY)} {c(info['pid'], YELLOW)}")
        print()
        print(hr())
        print(c("  Nenhuma acao especificada. Opcoes rapidas:", GRAY))
        print(hr())
        print()
        print(f"  {c('--name ', CYAN)}   Mostra instrucoes de como configurar o monitor")
        print(f"  {c('--start', CYAN)}   Executa todos os testes")
        print(f"  {c('--list ', CYAN)}   Lista todos os testes disponiveis")
        print(f"  {c('--help ', CYAN)}   Mostra ajuda completa")
        print()
