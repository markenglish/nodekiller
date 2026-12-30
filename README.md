# nodekiller

Shows which Node (and Bun/Deno) processes are holding ports, and kills them. No dependencies, so there is nothing to install.

![nodekiller listing three Node processes with their ports, projects and Kill buttons](screenshot.png)

## Get it

Needs Node 18 or newer.

```
git clone https://github.com/markenglish/nodekiller.git
cd nodekiller
```

## Use

Double-click `nodekiller.cmd` to open the UI at http://127.0.0.1:4999, or from this folder in a terminal:

```
node nodekiller.js                 open the UI
node nodekiller.js list            print a table
node nodekiller.js kill 3000 5173  free those ports
```

To run `nodekiller` from any folder, run `npm link` here once. `npm unlink -g nodekiller` undoes it.

Set `NODEKILLER_PORT` to move the UI off port 4999.

## Good to know

- Other apps (Adobe, editors, AI tools) run Node in the background too. Check the command before killing.
- "Unknown project" means the command had no full path in it. Windows doesn't expose a process's working folder.
- Kills on Windows are forced and include child processes.
- The PID and port are checked again just before each kill.

## License

MIT
