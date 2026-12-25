"""Deterministic shell completion script generation for agent-soc."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from typing import Iterable

SHELLS = ("bash", "zsh", "fish")


@dataclass(frozen=True)
class _Opt:
    flags: tuple[str, ...]
    takes_value: bool
    choices: tuple[str, ...] = ()
    metavar: str = ""


@dataclass(frozen=True)
class _Cmd:
    name: str
    options: tuple[_Opt, ...] = ()
    positionals: tuple[_Opt, ...] = ()


def _is_optional(action: argparse.Action) -> bool:
    return bool(action.option_strings)


def _opt_from_action(action: argparse.Action) -> _Opt:
    takes_value = not isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction,
                                          argparse._CountAction, argparse._HelpAction,
                                          argparse._VersionAction))
    choices: tuple[str, ...] = ()
    if action.choices is not None:
        # Keep deterministic order as declared.
        choices = tuple(str(c) for c in action.choices)
    metavar = ""
    if takes_value:
        metavar = str(action.metavar or action.dest or "").upper()
    return _Opt(flags=tuple(action.option_strings), takes_value=takes_value, choices=choices, metavar=metavar)


def _positional_from_action(action: argparse.Action) -> _Opt:
    choices = tuple(str(c) for c in action.choices) if action.choices is not None else ()
    metavar = str(action.metavar or action.dest or "").upper()
    return _Opt(flags=(metavar.lower() or "arg",), takes_value=True, choices=choices, metavar=metavar)


def _iter_subparsers(parser: argparse.ArgumentParser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action, action.choices
    return None, {}


def extract_commands(parser: argparse.ArgumentParser) -> tuple[tuple[_Opt, ...], tuple[_Cmd, ...]]:
    """Return (global_options, commands) from an argparse parser."""
    global_opts: list[_Opt] = []
    sub_action, choices = _iter_subparsers(parser)
    sub_action_names = {id(sub_action)} if sub_action is not None else set()

    for action in parser._actions:
        if id(action) in sub_action_names:
            continue
        if _is_optional(action):
            global_opts.append(_opt_from_action(action))

    commands: list[_Cmd] = []
    for name, subparser in choices.items():
        # Skip aliases that point to the same parser object under a different name? 
        # argparse stores the canonical name as the key; aliases are also keys sometimes.
        # We detect aliases by checking if another name maps to same parser and this isn't the first.
        pass
    # Deduplicate by parser identity while preserving order.
    seen: set[int] = set()
    for name, subparser in choices.items():
        if id(subparser) in seen:
            continue
        seen.add(id(subparser))
        opts: list[_Opt] = []
        positionals: list[_Opt] = []
        for action in subparser._actions:
            if isinstance(action, argparse._HelpAction):
                # include -h/--help as a flag
                opts.append(_Opt(flags=tuple(action.option_strings), takes_value=False))
                continue
            if _is_optional(action):
                opts.append(_opt_from_action(action))
            else:
                # positional (ignore SUPPRESS leftovers)
                if action.dest == argparse.SUPPRESS:
                    continue
                positionals.append(_positional_from_action(action))
        commands.append(_Cmd(name=name, options=tuple(opts), positionals=tuple(positionals)))

    return tuple(global_opts), tuple(commands)


def _sh_words(words: Iterable[str]) -> str:
    return " ".join(words)


def _bash_word(word: str) -> str:
    # Static tokens only (flags/command names/choices).
    return "'" + word.replace("'", "'\"'\"'") + "'"


def _augment_positional_choices(cmd: _Cmd) -> _Cmd:
    # Argparse doesn't declare choices for config-audit kind, but completion should.
    if cmd.name == "config-audit":
        positionals = []
        for p in cmd.positionals:
            if p.metavar == "KIND" and not p.choices:
                positionals.append(_Opt(flags=p.flags, takes_value=True, choices=("skill", "mcp"), metavar=p.metavar))
            else:
                positionals.append(p)
        return _Cmd(name=cmd.name, options=cmd.options, positionals=tuple(positionals))
    return cmd


def render_bash(parser: argparse.ArgumentParser, prog: str = "agent-soc") -> str:
    global_opts, commands = extract_commands(parser)
    commands = tuple(_augment_positional_choices(c) for c in commands)
    cmd_names = [c.name for c in commands]
    global_flags = [f for o in global_opts for f in o.flags]

    lines: list[str] = []
    lines.append("# bash completion for agent-soc")
    lines.append(f"_agent_soc_completions() {{")
    lines.append("  local cur prev words cword")
    lines.append("  _init_completion 2>/dev/null || {")
    lines.append("    COMPREPLY=()")
    lines.append("    cur=\"${COMP_WORDS[COMP_CWORD]}\"")
    lines.append("    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"")
    lines.append("    words=(\"${COMP_WORDS[@]}\")")
    lines.append("    cword=$COMP_CWORD")
    lines.append("  }")
    lines.append("")
    lines.append("  local commands='" + _sh_words(cmd_names) + "'")
    lines.append("  local global_opts='" + _sh_words(global_flags) + "'")
    lines.append("")
    lines.append("  local cmd=\"\"")
    lines.append("  local i")
    lines.append("  for ((i=1; i < cword; i++)); do")
    lines.append("    case \"${words[i]}\" in")
    for name in cmd_names:
        lines.append(f"      {name}) cmd='{name}'; break ;;")
    lines.append("      -*) ;;")
    lines.append("      *) ;;")
    lines.append("    esac")
    lines.append("  done")
    lines.append("")
    # Global option value completion (only --version/-h take no value)
    lines.append("  case \"$prev\" in")
    for o in global_opts:
        if o.takes_value and o.choices:
            for flag in o.flags:
                lines.append(f"    {flag}) COMPREPLY=( $(compgen -W '{_sh_words(o.choices)}' -- \"$cur\") ); return 0 ;;")
        elif o.takes_value:
            for flag in o.flags:
                lines.append(f"    {flag}) COMPREPLY=( $(compgen -f -- \"$cur\") ); return 0 ;;")
    lines.append("  esac")
    lines.append("")
    lines.append("  if [[ -n \"$cmd\" ]]; then")
    lines.append("    case \"$cmd\" in")
    for cmd in commands:
        cmd_flags = [f for o in cmd.options for f in o.flags]
        pos_choices: list[str] = []
        for p in cmd.positionals:
            pos_choices.extend(p.choices)
        lines.append(f"      {cmd.name})")
        lines.append("        case \"$prev\" in")
        for o in cmd.options:
            if o.takes_value and o.choices:
                for flag in o.flags:
                    lines.append(f"          {flag}) COMPREPLY=( $(compgen -W '{_sh_words(o.choices)}' -- \"$cur\") ); return 0 ;;")
            elif o.takes_value:
                for flag in o.flags:
                    lines.append(f"          {flag}) COMPREPLY=( $(compgen -f -- \"$cur\") ); return 0 ;;")
        lines.append("        esac")
        if pos_choices:
            lines.append("        if [[ \"$cur\" == -* ]]; then")
            lines.append(f"          COMPREPLY=( $(compgen -W '{_sh_words(cmd_flags)}' -- \"$cur\") )")
            lines.append("        else")
            lines.append(f"          COMPREPLY=( $(compgen -W '{_sh_words(cmd_flags + pos_choices)}' -- \"$cur\") )")
            lines.append("        fi")
            lines.append("        return 0")
            lines.append("        ;;")
        else:
            lines.append("        if [[ \"$cur\" == -* ]]; then")
            lines.append(f"          COMPREPLY=( $(compgen -W '{_sh_words(cmd_flags)}' -- \"$cur\") )")
            lines.append("        else")
            # Fall back to file completion for positional args/paths.
            lines.append(f"          COMPREPLY=( $(compgen -W '{_sh_words(cmd_flags)}' -- \"$cur\") )")
            lines.append("          [[ ${#COMPREPLY[@]} -eq 0 ]] && COMPREPLY=( $(compgen -f -- \"$cur\") )")
            lines.append("        fi")
            lines.append("        return 0")
            lines.append("        ;;")
    lines.append("    esac")
    lines.append("  fi")
    lines.append("")
    lines.append("  if [[ \"$cur\" == -* ]]; then")
    lines.append("    COMPREPLY=( $(compgen -W \"$global_opts\" -- \"$cur\") )")
    lines.append("  else")
    lines.append("    COMPREPLY=( $(compgen -W \"$global_opts $commands\" -- \"$cur\") )")
    lines.append("  fi")
    lines.append("  return 0")
    lines.append("}")
    lines.append(f"complete -F _agent_soc_completions {prog}")
    lines.append("")
    return "\n".join(lines)


def _zsh_escape(text: str) -> str:
    return text.replace("'", "'\"'\"'").replace(":", "\\:").replace("[", "\\[").replace("]", "\\]")


def _zsh_describe_opts(options: tuple[_Opt, ...]) -> list[str]:
    specs: list[str] = []
    for o in options:
        if not o.flags:
            continue
        desc = o.metavar.lower().replace("_", " ") if o.metavar else "value"
        if o.takes_value:
            if o.choices:
                choice_str = " ".join(o.choices)
                action = f"({choice_str})"
            else:
                action = "_files"
            if len(o.flags) == 1:
                specs.append(f"'{o.flags[0]}[{desc}]:{desc}:{action}'")
            else:
                # provide both forms
                for flag in o.flags:
                    specs.append(f"'{flag}[{desc}]:{desc}:{action}'")
        else:
            for flag in o.flags:
                specs.append(f"'{flag}[{desc}]'")
    return specs


def render_zsh(parser: argparse.ArgumentParser, prog: str = "agent-soc") -> str:
    global_opts, commands = extract_commands(parser)
    commands = tuple(_augment_positional_choices(c) for c in commands)
    cmd_names = [c.name for c in commands]

    lines: list[str] = []
    lines.append("#compdef agent-soc")
    lines.append("")
    lines.append(f"_agent_soc() {{")
    lines.append("  local -a commands")
    lines.append("  commands=(")
    for c in commands:
        lines.append(f"    '{c.name}:{c.name} command'")
    lines.append("  )")
    lines.append("")
    lines.append("  _arguments -C \\")
    for spec in _zsh_describe_opts(global_opts):
        lines.append(f"    {spec} \\")
    lines.append("    '1:command:->command' \\")
    lines.append("    '*::arg:->args'")
    lines.append("")
    lines.append("  case $state in")
    lines.append("    command)")
    lines.append("      _describe -t commands 'agent-soc command' commands")
    lines.append("      ;;")
    lines.append("    args)")
    lines.append("      case $words[1] in")
    for cmd in commands:
        specs = _zsh_describe_opts(cmd.options)
        pos_specs: list[str] = []
        for p in cmd.positionals:
            if p.choices:
                choice_str = " ".join(p.choices)
                pos_specs.append(f"'*: :({choice_str})'")
            else:
                pos_specs.append("'*:file:_files'")
        all_specs = specs + pos_specs
        lines.append(f"        {cmd.name})")
        if all_specs:
            lines.append("          _arguments \\")
            for i, spec in enumerate(all_specs):
                suffix = " \\" if i + 1 < len(all_specs) else ""
                lines.append(f"            {spec}{suffix}")
        else:
            lines.append("          :")
        lines.append("          ;;")
    lines.append("      esac")
    lines.append("      ;;")
    lines.append("  esac")
    lines.append("}")
    lines.append("")
    lines.append(f"_agent_soc \"$@\"")
    lines.append("")
    return "\n".join(lines)


def _fish_escape(text: str) -> str:
    return text.replace("'", "\\'")


def render_fish(parser: argparse.ArgumentParser, prog: str = "agent-soc") -> str:
    global_opts, commands = extract_commands(parser)
    commands = tuple(_augment_positional_choices(c) for c in commands)
    cmd_names = [c.name for c in commands]

    def fish_opt_spec(o: _Opt) -> list[str]:
        specs = []
        # fish uses -l long -s short
        longs = [f[2:] for f in o.flags if f.startswith("--")]
        shorts = [f[1:] for f in o.flags if f.startswith("-") and not f.startswith("--")]
        return longs, shorts

    lines: list[str] = []
    lines.append("# fish completion for agent-soc")
    lines.append(f"complete -c {prog} -e")
    lines.append("")
    # helper condition: no subcommand seen
    seen = " ".join(cmd_names)
    no_sub = f"__fish_use_subcommand"
    # global options
    for o in global_opts:
        longs, shorts = fish_opt_spec(o)
        for long in longs:
            parts = [f"complete -c {prog}", f"-n '{no_sub}'", f"-l '{_fish_escape(long)}'"]
            if shorts:
                parts.append(f"-s '{_fish_escape(shorts[0])}'")
                shorts = shorts[1:]
            if o.takes_value:
                parts.append("-r")
                if o.choices:
                    parts.append(f"-a '{' '.join(o.choices)}'")
            parts.append(f"-d '{_fish_escape(long)}'")
            lines.append(" ".join(parts))
        for short in shorts:
            parts = [f"complete -c {prog}", f"-n '{no_sub}'", f"-s '{_fish_escape(short)}'"]
            if o.takes_value:
                parts.append("-r")
                if o.choices:
                    parts.append(f"-a '{' '.join(o.choices)}'")
            lines.append(" ".join(parts))
    lines.append("")
    # subcommands
    for cmd in commands:
        lines.append(f"complete -c {prog} -n '{no_sub}' -f -a '{cmd.name}' -d '{cmd.name} command'")
    lines.append("")
    # per-command options
    for cmd in commands:
        cond = f"__fish_seen_subcommand_from {cmd.name}"
        for o in cmd.options:
            longs, shorts = fish_opt_spec(o)
            for long in longs:
                parts = [f"complete -c {prog}", f"-n '{cond}'", f"-l '{_fish_escape(long)}'"]
                if shorts:
                    parts.append(f"-s '{_fish_escape(shorts[0])}'")
                    shorts = shorts[1:]
                if o.takes_value:
                    parts.append("-r")
                    if o.choices:
                        parts.append(f"-a '{' '.join(o.choices)}'")
                else:
                    pass
                parts.append(f"-d '{_fish_escape(long)}'")
                lines.append(" ".join(parts))
            for short in shorts:
                parts = [f"complete -c {prog}", f"-n '{cond}'", f"-s '{_fish_escape(short)}'"]
                if o.takes_value:
                    parts.append("-r")
                    if o.choices:
                        parts.append(f"-a '{' '.join(o.choices)}'")
                lines.append(" ".join(parts))
        for p in cmd.positionals:
            if p.choices:
                lines.append(f"complete -c {prog} -n '{cond}' -f -a '{' '.join(p.choices)}'")
    lines.append("")
    return "\n".join(lines)


def render(shell: str, parser: argparse.ArgumentParser, prog: str = "agent-soc") -> str:
    if shell == "bash":
        return render_bash(parser, prog=prog)
    if shell == "zsh":
        return render_zsh(parser, prog=prog)
    if shell == "fish":
        return render_fish(parser, prog=prog)
    raise ValueError(f"unsupported shell: {shell}")


def completion_for(shell: str, *, prog: str = "agent-soc") -> str:
    from .cli import build_parser

    return render(shell, build_parser(), prog=prog)
