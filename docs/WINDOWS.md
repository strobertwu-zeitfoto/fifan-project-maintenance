# Windows 原生运行

1.8.0 用同一套检查、计划和恢复规则处理 macOS 与 Windows。Windows 验证目标为本地固定磁盘、NTFS、x64 CPython 3.13.17（工作流基准）及 3.14.7（初版验证）。需要 Python 3.9 以上的声明沿用原项目，不代表所有 Windows 解释器都已验证。旧版 1.6.0 和 1.7.0 无法在原生 Windows 中启动。

在可信的 1.8.0 源码根目录使用 PowerShell。以下示例会新建独立环境并安装项目固定依赖，首次安装可能需要网络。若已有本机部署，直接用已登记的入口。

```powershell
# $WorkflowPython 为已核实的本机工作流解释器绝对路径
& $WorkflowPython -I -B -c "import sys; sys.exit(sys.version_info[:3] != (3,13,17))"
if ($LASTEXITCODE -ne 0) { throw "需要 Python 3.13.17" }
& $WorkflowPython -m venv .venv
if ($LASTEXITCODE -ne 0) { throw "独立环境创建失败" }
& .\.venv\Scripts\python.exe -V
& .\.venv\Scripts\python.exe -m pip install .
$cli = (Resolve-Path .\.venv\Scripts\fifan-maintain.exe).Path
& $cli --version
& .\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s tests -p 'test_win*.py' -v
```

也可将安装命令最后的点换成匹配的 1.8.0 wheel 绝对路径。安装 Skill 时，将模板中的整个 `<工具安装目录>/bin/fifan-maintain` 替换成实际的 exe 绝对路径。保留目标机已登记的 Skill 位置，避免重复安装。

检查时使用工程外可信工作目录，按[使用说明](USAGE.md)的参数传入授权根和文件。输出按 UTF-8 解码。检查目标不执行脚本。搜索验证需要可信 PATH 中的 rg.exe。缺失时不要把工程目录加入 PATH。

## 边界与恢复

[Windows 维护边界](../skill/references/windows.md)列出受限路径、私有记录、隔离批准和占用条件。目录锁按卷和文件 ID 跨进程串行化，无法排除其他编辑器，操作前暂停写入者。保留原计划和日志。遇中断先核实原项目、版本、配置、计划指纹和真实文件状态，再按原工作流恢复，冲突不得强制覆盖。

文件落盘使用写穿和文件刷新，Windows 的目录句柄检查不能证明目录已持久化。已验证范围不包括断电、共享网络盘、特殊审计 SACL、云同步或外部非协作写入的全部竞争。普通替换会核对权限和元数据。未提供递归占用证明时，默认的严格归档与清理策略保持阻断。
